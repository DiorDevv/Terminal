package squid

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateUsername(t *testing.T) {
	valid := []string{"admin", "jamshid", "user.name", "user-name", "user_1"}
	for _, u := range valid {
		if err := validateUsername(u); err != nil {
			t.Errorf("validateUsername(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{"", "ab", strings.Repeat("a", 33), "user name", "user:name", "user/name"}
	for _, u := range invalid {
		if err := validateUsername(u); err == nil {
			t.Errorf("validateUsername(%q) expected error, got none", u)
		}
	}
}

func hasHtpasswd(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("htpasswd"); err != nil {
		t.Skip("htpasswd not available in test environment")
	}
}

func TestUserAddListRemove(t *testing.T) {
	hasHtpasswd(t)

	dir := t.TempDir()
	passwdPath := filepath.Join(dir, "passwd")
	um := NewUserManager(passwdPath, "authenticated_users", "/usr/lib/squid/basic_ncsa_auth", "htpasswd", nil)

	if err := um.AddUser("alice", "hunter22"); err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	if err := um.AddUser("bob", "hunter33"); err != nil {
		t.Fatalf("AddUser: %v", err)
	}

	users, err := um.ListUsers()
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users, got %v", users)
	}

	if err := um.RemoveUser("alice"); err != nil {
		t.Fatalf("RemoveUser: %v", err)
	}

	users, err = um.ListUsers()
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 1 || users[0] != "bob" {
		t.Fatalf("expected only bob to remain, got %v", users)
	}
}

func TestEnsureAuthDirectivesIdempotent(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "squid.conf")
	passwdPath := filepath.Join(dir, "passwd")

	initial := "acl Safe_ports port 80\nhttp_access deny !Safe_ports\nhttp_access allow localhost\nhttp_access deny all\n"
	if err := os.WriteFile(confPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("write initial conf: %v", err)
	}

	mgr := NewManager(confPath, "true")
	um := NewUserManager(passwdPath, "authenticated_users", "/usr/lib/squid/basic_ncsa_auth", "htpasswd", mgr)

	if err := um.EnsureAuthDirectives(); err != nil {
		t.Fatalf("EnsureAuthDirectives (first call): %v", err)
	}

	content, err := mgr.ReadConfig()
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	if !strings.Contains(content, "acl authenticated_users proxy_auth REQUIRED") {
		t.Fatalf("expected acl line to be inserted, got:\n%s", content)
	}

	denyAllIdx := strings.LastIndex(content, "http_access deny all")
	allowAuthIdx := strings.Index(content, "http_access allow authenticated_users")
	if allowAuthIdx == -1 || denyAllIdx == -1 || allowAuthIdx > denyAllIdx {
		t.Fatalf("expected allow authenticated_users before deny all, got:\n%s", content)
	}

	firstPassContent := content

	if err := um.EnsureAuthDirectives(); err != nil {
		t.Fatalf("EnsureAuthDirectives (second call): %v", err)
	}
	content, err = mgr.ReadConfig()
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	if content != firstPassContent {
		t.Fatalf("EnsureAuthDirectives should be a no-op on second call, config changed:\nbefore:\n%s\nafter:\n%s", firstPassContent, content)
	}
}

const authBlockOld = "# --- squidadmin: proxy authentication ---\nauth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd\nauth_param basic realm Squid Proxy\nauth_param basic credentialsttl 2 hours\nacl authenticated_users proxy_auth REQUIRED\nhttp_access allow authenticated_users\n# --- end squidadmin ---\n"

func authManager(t *testing.T, conf string) (*UserManager, *Manager) {
	t.Helper()
	confPath := filepath.Join(t.TempDir(), "squid.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(confPath, "true")
	mgr.SetHistory(newTestHistory(t))
	return NewUserManager(filepath.Join(t.TempDir(), "passwd"), "authenticated_users", "/usr/lib/squid/basic_ncsa_auth", "htpasswd", mgr), mgr
}

// A deleted account (or a replaced password) keeps working until squid's cached
// login expires, and a reload does not clear that cache; so the cache time is
// how long a revoked credential stays alive. New installs get a short one.
func TestNewAuthBlockUsesAShortCredentialsCacheTime(t *testing.T) {
	um, mgr := authManager(t, "http_access allow localhost\nhttp_access deny all\n")
	if err := um.EnsureAuthDirectives(); err != nil {
		t.Fatal(err)
	}
	conf, _ := mgr.ReadConfig()
	if !strings.Contains(conf, "auth_param basic credentialsttl "+DefaultCredentialsTTL+"\n") {
		t.Errorf("default cache time not written:\n%s", conf)
	}
	if strings.Contains(conf, "2 hours") {
		t.Errorf("the old 2-hour cache time must not be written any more:\n%s", conf)
	}

	um2, mgr2 := authManager(t, "http_access allow localhost\nhttp_access deny all\n")
	um2.CredentialsTTL = "30 seconds"
	if err := um2.EnsureAuthDirectives(); err != nil {
		t.Fatal(err)
	}
	if conf, _ := mgr2.ReadConfig(); !strings.Contains(conf, "credentialsttl 30 seconds\n") {
		t.Errorf("configured cache time not used:\n%s", conf)
	}

	// An invalid setting must never reach squid.conf.
	um3, mgr3 := authManager(t, "http_access allow localhost\nhttp_access deny all\n")
	um3.CredentialsTTL = "forever; deny all"
	if err := um3.EnsureAuthDirectives(); err != nil {
		t.Fatal(err)
	}
	if conf, _ := mgr3.ReadConfig(); strings.Contains(conf, "forever") || !strings.Contains(conf, "credentialsttl "+DefaultCredentialsTTL) {
		t.Errorf("invalid time leaked or default missing:\n%s", conf)
	}
}

func TestValidCredentialsTTL(t *testing.T) {
	for _, ok := range []string{"1 minute", "30 seconds", "2 hours", "5 minutes", "1 second", "999999 hours"} {
		if !ValidCredentialsTTL(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "0 seconds", "1", "minute", "1 minute\ndeny all", "1 min", "-5 seconds", "1  minute", "1 day", "2 hours extra", "1000000 hours", " 1 minute"} {
		if ValidCredentialsTTL(bad) {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestMigrationShortensOnlyTheLegacyValueInsideThePanelBlock(t *testing.T) {
	um, mgr := authManager(t, "http_port 3128\n"+authBlockOld+"http_access deny all\n")
	changed, err := um.MigrateAuthDirectives()
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	conf, _ := mgr.ReadConfig()
	if strings.Contains(conf, "credentialsttl 2 hours") || !strings.Contains(conf, "credentialsttl "+DefaultCredentialsTTL+"\n") {
		t.Errorf("not migrated:\n%s", conf)
	}
	// Nothing else moved.
	want := strings.Replace("http_port 3128\n"+authBlockOld+"http_access deny all\n", "credentialsttl 2 hours", "credentialsttl "+DefaultCredentialsTTL, 1)
	if conf != want {
		t.Errorf("only that one line may change:\n got:\n%s\nwant:\n%s", conf, want)
	}
	v, err := mgr.History().(*SQLHistory).Latest()
	if err != nil || !strings.Contains(v.Comment, "credentials cache") {
		t.Errorf("the change should be in the history with a clear comment: %+v %v", v, err)
	}

	// Idempotent.
	if again, err := um.MigrateAuthDirectives(); err != nil || again {
		t.Errorf("second run: changed=%v err=%v", again, err)
	}
}

func TestMigrationLeavesEverythingElseAlone(t *testing.T) {
	cases := map[string]string{
		"authentication never enabled":          "http_access allow localhost\nhttp_access deny all\n",
		"a value chosen by hand":                strings.Replace(authBlockOld, "2 hours", "10 minutes", 1),
		"a 2-hour line outside the panel block": "auth_param basic credentialsttl 2 hours\nhttp_access deny all\n",
		"a 2-hour line after the block ended":   strings.Replace(authBlockOld, "2 hours", "3 minutes", 1) + "auth_param basic credentialsttl 2 hours\nhttp_access deny all\n",
		"the panel's own new value":             strings.Replace(authBlockOld, "2 hours", DefaultCredentialsTTL, 1),
	}
	for name, conf := range cases {
		t.Run(name, func(t *testing.T) {
			um, mgr := authManager(t, conf)
			changed, err := um.MigrateAuthDirectives()
			if err != nil || changed {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
			if got, _ := mgr.ReadConfig(); got != conf {
				t.Errorf("config must be untouched:\n%s", got)
			}
			if vs, _ := mgr.History().List(5); len(vs) != 0 {
				t.Errorf("no history entry for a no-op: %+v", vs)
			}
		})
	}
}

func TestForeignAuthIsRecognised(t *testing.T) {
	const helper, passwd = "/usr/lib/squid/basic_ncsa_auth", "/etc/squid/passwd"
	for name, tc := range map[string]struct {
		conf string
		want string
	}{
		"none":              {"http_access allow all\n", ""},
		"panel block":       {authBlockMarker + "\nauth_param basic program " + helper + " " + passwd + "\n# --- end squidadmin ---\n", ""},
		"copy in a block":   {accessBlockStart + "\nauth_param basic program " + helper + " " + passwd + "\n" + accessBlockEnd + "\n", ""},
		"same file by hand": {"auth_param basic program " + helper + " " + passwd + "\n", ""},
		"kerberos":          {"auth_param negotiate program /usr/lib/squid/negotiate_kerberos_auth -s GSS_C_NO_NAME\n", "negotiate (/usr/lib/squid/negotiate_kerberos_auth)"},
		"other file":        {"auth_param basic program " + helper + " /etc/squid/other\n", "basic (" + helper + ")"},
		"ldap":              {"auth_param basic program /usr/lib/squid/basic_ldap_auth -b dc=corp\n", "basic (/usr/lib/squid/basic_ldap_auth)"},
		"comment":           {"# auth_param negotiate program /x\n", ""},
	} {
		if got := foreignAuthIn(tc.conf, helper, passwd); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
