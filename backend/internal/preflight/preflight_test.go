package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A copy of a company's /etc/squid, checked with --root (no squid binary).
func copyOf(t *testing.T, files map[string]string) Options {
	t.Helper()
	root := t.TempDir()
	for p, c := range files {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Options{Conf: "/etc/squid/squid.conf", Root: root, BlacklistPath: "/etc/squid/blocked_sites.txt",
		PasswdPath: "/etc/squid/passwd", AccessLog: "/var/log/squid/access.log"}
}

func find(t *testing.T, r Report, id string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("no finding %q in %+v", id, r.Findings)
	return Finding{}
}

const stock = `# TAG: ssl_bump  (documentation only, not configured)
#  ssl_bump peek all
acl localnet src 10.0.0.0/8
acl SSL_ports port 443
http_access deny !Safe_ports
http_access allow localhost
include /etc/squid/conf.d/*.conf
http_access deny all
http_port 3128
`

func TestStockConfig(t *testing.T) {
	o := copyOf(t, map[string]string{
		"etc/squid/squid.conf":       stock,
		"etc/squid/conf.d/site.conf": "http_access allow localnet\n",
	})
	r, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Worst() == Fail {
		t.Errorf("stock config must not block: %s", r.Text())
	}
	for _, f := range r.Findings {
		if f.ID == "ssl_bump" {
			t.Error("ssl_bump only in comments is not configured")
		}
	}
	if !strings.Contains(find(t, r, "http_access").Detail, "localhost; localnet") {
		t.Errorf("allow rules from included files, in order: %q", find(t, r, "http_access").Detail)
	}
	if find(t, r, "auth").Status != Info {
		t.Error("no login configured is information")
	}
	// The blacklist lines go in before the first allow, nowhere else.
	want := []string{"+ ", "acl blocked_sites dstdomain \"/etc/squid/blocked_sites.txt\"", "http_access deny blocked_sites"}
	joined := strings.Join(r.FirstStartDiff, "\n")
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Errorf("diff misses %q:\n%s", w, joined)
		}
	}
	if countAdded(r.FirstStartDiff) != 2 || strings.Contains(joined, "\n- ") {
		t.Errorf("exactly two added lines, nothing removed:\n%s", joined)
	}
	if !strings.Contains(r.Text(), "Natija:") {
		t.Error("text summary")
	}
}

// A typical company proxy: AD login, custom log format, existing limits,
// ssl-bump port, a missing include.
func TestCompanyConfigRaisesTheRightWarnings(t *testing.T) {
	o := copyOf(t, map[string]string{"etc/squid/squid.conf": `
auth_param negotiate program /usr/lib/squid/negotiate_kerberos_auth -s HTTP/proxy.corp.local@CORP.LOCAL
acl ad_users proxy_auth REQUIRED
logformat corp %ts.%03tu %>a %un %rm %ru %>Hs
access_log daemon:/var/log/squid/corp.log corp
delay_pools 1
delay_class 1 1
http_port 3128 ssl-bump cert=/etc/squid/ca.pem
include /etc/squid/missing.conf
http_access allow ad_users
http_access deny all
`})
	r, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]Status{
		"auth": Warn, "access_log": Warn, "delay_pools": Warn, "ports": Warn,
		"ssl_bump": Info, "includes_missing": Warn,
	} {
		if f := find(t, r, id); f.Status != want {
			t.Errorf("%s = %s, want %s (%s)", id, f.Status, want, f.Detail)
		}
	}
	if !strings.Contains(find(t, r, "auth").Detail, "FOYDALANMANG") {
		t.Error("AD login: warn against the proxy users page")
	}
	if r.Worst() != Warn {
		t.Errorf("worst = %s", r.Worst())
	}
}

func TestBlockers(t *testing.T) {
	o := copyOf(t, map[string]string{"etc/squid/squid.conf": "access_log none\nhttp_access deny all\n"})
	r, _ := Run(o)
	if find(t, r, "access_log").Status != Fail || r.Worst() != Fail {
		t.Error("no access log: statistics cannot work")
	}
	if find(t, r, "http_access").Status != Warn {
		t.Error("no allow rule at all")
	}
}

func TestOtherPasswdFileAndNativeLogElsewhere(t *testing.T) {
	o := copyOf(t, map[string]string{"etc/squid/squid.conf": `
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/users.htpasswd
access_log stdio:/srv/logs/access.log squid
http_access allow all
`})
	r, _ := Run(o)
	if f := find(t, r, "auth"); f.Status != Warn || !strings.Contains(f.Detail, "SQUID_PASSWD_PATH=/etc/squid/users.htpasswd") {
		t.Errorf("auth: %+v", f)
	}
	if f := find(t, r, "access_log"); f.Status != Warn || !strings.Contains(f.Detail, "SQUID_ACCESS_LOG=/srv/logs/access.log") {
		t.Errorf("access_log: %+v", f)
	}
}

func TestBuiltinLogFormatIsNotNative(t *testing.T) {
	o := copyOf(t, map[string]string{"etc/squid/squid.conf": "access_log /var/log/squid/access.log combined\nhttp_access allow all\n"})
	r, _ := Run(o)
	if find(t, r, "access_log").Status != Warn {
		t.Error("combined format is not squid's native one")
	}
}

func TestNothingIsWritten(t *testing.T) {
	o := copyOf(t, map[string]string{"etc/squid/squid.conf": stock})
	before, _ := os.ReadFile(filepath.Join(o.Root, "etc/squid/squid.conf"))
	Run(o)
	after, _ := os.ReadFile(filepath.Join(o.Root, "etc/squid/squid.conf"))
	if string(before) != string(after) {
		t.Fatal("preflight must not change anything")
	}
	if _, err := os.Stat(filepath.Join(o.Root, "etc/squid/blocked_sites.txt")); err == nil {
		t.Fatal("must not create files")
	}
}
