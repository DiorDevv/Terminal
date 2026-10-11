package doctor

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"squidadmin/backend/internal/db"
	"squidadmin/backend/internal/monitor"
	"squidadmin/backend/internal/squid"
	"squidadmin/backend/internal/tlsserve"
)

const goodConf = "http_port 3128\n# --- squidadmin: access rules (managed, do not edit by hand) ---\nhttp_access deny all\n# --- end squidadmin: access rules ---\n"

type fixture struct {
	dir string
	env Env
}

// newFixture builds an environment in which every check passes; each test then
// breaks exactly one thing.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses shell scripts")
	}
	dir := t.TempDir()

	bin := filepath.Join(dir, "squid")
	script := `#!/bin/sh
d=$(dirname "$0")
[ "$1" = "-v" ] && { echo "Squid Cache: Version 7.0-test"; exit 0; }
[ "$2" = "parse" ] && { [ -f "$d/fail_parse" ] && { echo "FATAL: bad directive"; echo "second"; echo "third"; echo "fourth"; exit 1; }; exit 0; }
[ "$2" = "check" ] && { [ -f "$d/stopped" ] && exit 1; exit 0; }
exit 0
`
	write(t, bin, script, 0o755)

	conf := filepath.Join(dir, "etc", "squid.conf")
	write(t, conf, goodConf, 0o644)
	write(t, filepath.Join(dir, "etc", "blocked_sites.txt"), "", 0o644)
	write(t, filepath.Join(dir, "etc", "passwd"), "", 0o644)
	write(t, filepath.Join(dir, "log", "access.log"), "", 0o644)
	helper := filepath.Join(dir, "helper")
	write(t, helper, "#!/bin/sh\n", 0o755)
	if err := os.MkdirAll(filepath.Join(dir, "lists"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}

	mgr := squid.NewManager(conf, bin)
	return &fixture{dir: dir, env: Env{
		Mgr:           mgr,
		AccessLog:     filepath.Join(dir, "log", "access.log"),
		LogDir:        filepath.Join(dir, "log"),
		PasswdPath:    filepath.Join(dir, "etc", "passwd"),
		BlacklistPath: filepath.Join(dir, "etc", "blocked_sites.txt"),
		BlocklistDir:  filepath.Join(dir, "lists"),
		DBPath:        filepath.Join(data, "panel.db"),
		HtpasswdBin:   "true",
		AuthHelper:    helper,
		DiskPaths:     []string{dir},
		BindAddr:      "127.0.0.1",
	}}
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func find(t *testing.T, r Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q is not in the report", id)
	return Check{}
}

func expect(t *testing.T, r Report, id string, want Status) Check {
	t.Helper()
	c := find(t, r, id)
	if c.Status != want {
		t.Errorf("%s = %s (%q), want %s", id, c.Status, c.Detail, want)
	}
	return c
}

func notRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
}

func TestEverythingPassesOnAHealthySetup(t *testing.T) {
	f := newFixture(t)
	r := Run(context.Background(), f.env)

	for _, c := range r.Checks {
		if c.Status != OK && c.Status != Skip {
			t.Errorf("%s = %s (%q), want ok or skip on a healthy setup", c.ID, c.Status, c.Detail)
		}
	}
	if r.Status != OK {
		t.Errorf("overall %s, want ok", r.Status)
	}
	if r.Summary.Fail != 0 || r.Summary.Warn != 0 {
		t.Errorf("summary %+v, want no warnings or failures", r.Summary)
	}
	if got := r.Summary.OK + r.Summary.Skip; got != len(r.Checks) {
		t.Errorf("summary counts %d of %d checks", got, len(r.Checks))
	}
	if r.GeneratedAt == 0 {
		t.Error("generated_at not set")
	}
	if c := find(t, r, "squid_binary"); !strings.Contains(c.Detail, "7.0-test") {
		t.Errorf("squid version not reported: %q", c.Detail)
	}
}

func TestReportKeepsAFixedOrderWithNoDuplicates(t *testing.T) {
	f := newFixture(t)
	a, b := Run(context.Background(), f.env), Run(context.Background(), f.env)
	seen := map[string]bool{}
	for i, c := range a.Checks {
		if seen[c.ID] {
			t.Errorf("duplicate check id %s", c.ID)
		}
		seen[c.ID] = true
		if b.Checks[i].ID != c.ID {
			t.Errorf("order changed between runs at %d: %s vs %s", i, c.ID, b.Checks[i].ID)
		}
		if c.Group == "" {
			t.Errorf("%s has no group", c.ID)
		}
	}
}

func TestSquidProblems(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Dir(f.env.Mgr.Bin)

	// Cannot run squid at all.
	broken := f.env
	broken.Mgr = squid.NewManager(f.env.Mgr.ConfPath, filepath.Join(dir, "nope"))
	expect(t, Run(context.Background(), broken), "squid_binary", Fail)

	// Not running is a warning: the panel can start it.
	write(t, filepath.Join(dir, "stopped"), "", 0o644)
	expect(t, Run(context.Background(), f.env), "squid_running", Warn)
	os.Remove(filepath.Join(dir, "stopped"))

	// The parser rejects the file; only the first lines are kept.
	write(t, filepath.Join(dir, "fail_parse"), "", 0o644)
	c := expect(t, Run(context.Background(), f.env), "config_parses", Fail)
	if !strings.Contains(c.Detail, "bad directive") || strings.Contains(c.Detail, "fourth") {
		t.Errorf("detail should hold the first 3 lines of the error: %q", c.Detail)
	}
}

func TestUnbalancedBlocks(t *testing.T) {
	cases := []struct {
		name, conf, want string // want is a substring; "" means balanced
	}{
		{"empty", "", ""},
		{"no blocks", "http_port 3128\n", ""},
		{"paired", goodConf, ""},
		{"two paired", goodConf + goodConf, ""},
		{"proxy auth block", "# --- squidadmin: proxy authentication ---\nauth_param basic\n# --- end squidadmin ---\n", ""},
		{"indented markers", "  # --- squidadmin: x ---\n  # --- end squidadmin: x ---\n", ""},
		{"never closed", "# --- squidadmin: settings ---\nhttp_port 1\n", "line 1: block is never closed"},
		{"stray end", "http_port 1\n# --- end squidadmin: settings ---\n", "line 2: end marker without a start"},
		{"nested start", "# --- squidadmin: a ---\n# --- squidadmin: b ---\n# --- end squidadmin ---\n", "line 2: block started while the one from line 1"},
		{"second never closed", goodConf + "# --- squidadmin: y ---\n", "never closed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := unbalancedBlocks(tc.conf)
			if tc.want == "" && got != "" {
				t.Fatalf("balanced config reported: %q", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want it to contain %q", got, tc.want)
			}
		})
	}

	f := newFixture(t)
	write(t, f.env.Mgr.ConfPath, "# --- squidadmin: settings ---\n", 0o644)
	expect(t, Run(context.Background(), f.env), "config_blocks", Fail)
}

func TestConfigFileWritability(t *testing.T) {
	notRoot(t)
	f := newFixture(t)
	confDir := filepath.Dir(f.env.Mgr.ConfPath)

	// Directory read-only but the file itself writable: atomic write is lost.
	if err := os.Chmod(confDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(confDir, 0o755) })
	c := expect(t, Run(context.Background(), f.env), "config_writable", Warn)
	if !strings.Contains(c.Detail, "directory") {
		t.Errorf("detail should say the directory is the problem: %q", c.Detail)
	}

	// Neither writable.
	if err := os.Chmod(f.env.Mgr.ConfPath, 0o444); err != nil {
		t.Fatal(err)
	}
	expect(t, Run(context.Background(), f.env), "config_writable", Fail)

	// Missing entirely.
	os.Chmod(confDir, 0o755)
	os.Remove(f.env.Mgr.ConfPath)
	expect(t, Run(context.Background(), f.env), "config_writable", Fail)
}

func TestFileChecks(t *testing.T) {
	f := newFixture(t)
	e := f.env

	e.BlacklistPath = filepath.Join(f.dir, "missing.txt")
	expect(t, Run(context.Background(), e), "blacklist_file", Fail)
	e = f.env
	e.BlacklistPath = ""
	expect(t, Run(context.Background(), e), "blacklist_file", Skip)

	e = f.env
	e.PasswdPath = filepath.Join(f.dir, "missing-passwd")
	expect(t, Run(context.Background(), e), "passwd_file", Warn)

	e = f.env
	e.AccessLog = filepath.Join(f.dir, "log", "none.log")
	expect(t, Run(context.Background(), e), "access_log", Warn)

	e = f.env
	e.BlocklistDir = ""
	expect(t, Run(context.Background(), e), "blocklist_dir", Skip)
	e.BlocklistDir = filepath.Join(f.dir, "new-lists") // absent, parent writable: created on first use
	expect(t, Run(context.Background(), e), "blocklist_dir", OK)
	e.BlocklistDir = f.env.PasswdPath // a file, not a directory
	expect(t, Run(context.Background(), e), "blocklist_dir", Warn)

	e = f.env
	e.AuthHelper = filepath.Join(f.dir, "nohelper")
	expect(t, Run(context.Background(), e), "auth_helper", Warn)
	write(t, e.AuthHelper, "x", 0o644)
	if c := expect(t, Run(context.Background(), e), "auth_helper", Warn); !strings.Contains(c.Detail, "not executable") {
		t.Errorf("detail: %q", c.Detail)
	}
	e.AuthHelper = ""
	expect(t, Run(context.Background(), e), "auth_helper", Skip)

	e = f.env
	e.HtpasswdBin = "definitely-not-installed-htpasswd"
	expect(t, Run(context.Background(), e), "htpasswd_bin", Warn)
}

func TestListFileInReadOnlyFileButWritableDirIsFine(t *testing.T) {
	notRoot(t)
	f := newFixture(t)
	// The panel replaces the file by rename, which only needs the directory.
	if err := os.Chmod(f.env.PasswdPath, 0o444); err != nil {
		t.Fatal(err)
	}
	expect(t, Run(context.Background(), f.env), "passwd_file", OK)
}

func TestDataDir(t *testing.T) {
	notRoot(t)
	f := newFixture(t)
	data := filepath.Dir(f.env.DBPath)

	if err := os.Chmod(data, 0o755); err != nil {
		t.Fatal(err)
	}
	c := expect(t, Run(context.Background(), f.env), "data_dir", Warn)
	if !strings.Contains(c.Detail, "0755") {
		t.Errorf("detail should show the mode: %q", c.Detail)
	}

	// Group access alone is already too open for password hashes and sessions.
	if err := os.Chmod(data, 0o750); err != nil {
		t.Fatal(err)
	}
	expect(t, Run(context.Background(), f.env), "data_dir", Warn)
	if err := os.Chmod(data, 0o705); err != nil {
		t.Fatal(err)
	}
	expect(t, Run(context.Background(), f.env), "data_dir", Warn)

	if err := os.Chmod(data, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(data, 0o700) })
	expect(t, Run(context.Background(), f.env), "data_dir", Fail)

	e := f.env
	e.DBPath = filepath.Join(f.dir, "gone", "panel.db")
	expect(t, Run(context.Background(), e), "data_dir", Fail)
}

func TestDiskSpace(t *testing.T) {
	f := newFixture(t)
	e := f.env
	e.DiskPaths = []string{filepath.Join(f.dir, "does-not-exist")}
	expect(t, Run(context.Background(), e), "disk_space", Warn)

	e.DiskPaths = nil
	expect(t, Run(context.Background(), e), "disk_space", OK)
}

func TestDiskThresholds(t *testing.T) {
	f := newFixture(t)
	defer func(orig func(string) (monitor.Usage, error)) { diskUsage = orig }(diskUsage)

	pct := map[string]float64{}
	diskUsage = func(p string) (monitor.Usage, error) {
		return monitor.Usage{Path: p, UsedPercent: pct[p]}, nil
	}
	e := f.env

	for _, tc := range []struct {
		pct  float64
		want Status
	}{{0, OK}, {84.9, OK}, {85, Warn}, {94.9, Warn}, {95, Fail}, {100, Fail}} {
		pct["/a"] = tc.pct
		e.DiskPaths = []string{"/a"}
		c := expect(t, Run(context.Background(), e), "disk_space", tc.want)
		if tc.want != OK && !strings.Contains(c.Detail, "/a") {
			t.Errorf("%.1f%%: detail should name the path: %q", tc.pct, c.Detail)
		}
	}

	// The worst filesystem wins, whatever the order.
	pct["/a"], pct["/bb"] = 90, 97
	e.DiskPaths = []string{"/a", "/bb"}
	if c := expect(t, Run(context.Background(), e), "disk_space", Fail); !strings.Contains(c.Detail, "/bb") {
		t.Errorf("the failing path should be reported: %q", c.Detail)
	}
	e.DiskPaths = []string{"/bb", "/a"}
	expect(t, Run(context.Background(), e), "disk_space", Fail)

	// One warning first, then a failure later in the list still ends as fail.
	pct["/a"], pct["/bb"] = 96, 90
	e.DiskPaths = []string{"/bb", "/a"}
	expect(t, Run(context.Background(), e), "disk_space", Fail)
}

func TestCacheManager(t *testing.T) {
	f := newFixture(t)
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}))
	defer srv.Close()

	e := f.env
	e.ManagerURL = srv.URL
	expect(t, Run(context.Background(), e), "cache_manager", OK)

	status = http.StatusForbidden
	c := expect(t, Run(context.Background(), e), "cache_manager", Warn)
	if !strings.Contains(c.Detail, "403") {
		t.Errorf("detail should carry the HTTP status: %q", c.Detail)
	}

	e.ManagerURL = "http://127.0.0.1:1/info"
	expect(t, Run(context.Background(), e), "cache_manager", Warn)

	e.ManagerURL = ""
	expect(t, Run(context.Background(), e), "cache_manager", Skip)

	// Not asked while squid is down: the answer would only repeat squid_running.
	e.ManagerURL = srv.URL
	write(t, filepath.Join(filepath.Dir(f.env.Mgr.Bin), "stopped"), "", 0o644)
	expect(t, Run(context.Background(), e), "cache_manager", Skip)
}

func TestPanelHTTPS(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		bind   string
		secure bool
		want   Status
	}{
		{"127.0.0.1", false, OK},
		{"::1", false, OK},
		{"localhost", false, OK},
		{"", false, Warn},
		{"0.0.0.0", false, Warn},
		{"192.168.1.5", false, Warn},
		{"", true, OK},
		{"0.0.0.0", true, OK},
	}
	for _, tc := range cases {
		e := f.env
		e.BindAddr, e.CookieSecure = tc.bind, tc.secure
		expect(t, Run(context.Background(), e), "panel_https", tc.want)
	}
}

type fakeCert struct{ info tlsserve.Info }

func (f fakeCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
func (f fakeCert) Current() tlsserve.Info                                        { return f.info }

func TestPanelHTTPSServedByThePanel(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		left time.Duration
		want Status
		text string
	}{
		{400 * 24 * time.Hour, OK, "valid until"},
		{10 * 24 * time.Hour, Warn, "expires in 10 days"},
		{-time.Hour, Fail, "expired"},
	} {
		e := f.env
		e.BindAddr = "0.0.0.0" // plain HTTP on every interface would be a warning
		e.Now = func() time.Time { return now }
		e.TLS = fakeCert{tlsserve.Info{Mode: "self-signed", NotAfter: now.Add(tc.left), Fingerprint: "AB:CD"}}
		r := Run(context.Background(), e)
		c := expect(t, r, "panel_https", tc.want)
		if !strings.Contains(c.Detail, tc.text) || !strings.Contains(c.Detail, "AB:CD") {
			t.Errorf("%v left: detail %q", tc.left, c.Detail)
		}
	}
}

func TestAutostartWritable(t *testing.T) {
	f := newFixture(t)

	// Not a systemd host: does not apply.
	expect(t, Run(context.Background(), f.env), "autostart_writable", Skip)

	f.env.Mgr.Systemd = true
	defer func(orig func(string) bool) { isReadOnly = orig }(isReadOnly)

	isReadOnly = func(string) bool { return false }
	expect(t, Run(context.Background(), f.env), "autostart_writable", OK)

	// The A.1 situation: ProtectSystem=full makes /etc read-only.
	isReadOnly = func(p string) bool { return strings.HasPrefix(p, "/etc/") }
	c := expect(t, Run(context.Background(), f.env), "autostart_writable", Fail)
	if !strings.Contains(c.Detail, "/etc/systemd/system") {
		t.Errorf("detail should name the paths: %q", c.Detail)
	}

	// One read-only rc directory is enough to break `systemctl enable`.
	isReadOnly = func(p string) bool { return p == "/etc/rc2.d" }
	c = expect(t, Run(context.Background(), f.env), "autostart_writable", Fail)
	if !strings.Contains(c.Detail, "/etc/rc2.d") || strings.Contains(c.Detail, "rc3.d") {
		t.Errorf("only the read-only path should be listed: %q", c.Detail)
	}
}

// fakeSudo installs a `sudo` that answers `sudo -n -l <cmd...>` from an allow
// list (one full command line per line), like the real one would.
func fakeSudo(t *testing.T, f *fixture, allowed []string) {
	t.Helper()
	bindir := filepath.Join(f.dir, "bin")
	write(t, filepath.Join(f.dir, "allowed"), strings.Join(allowed, "\n")+"\n", 0o644)
	write(t, filepath.Join(bindir, "sudo"), `#!/bin/sh
[ "$1" = "-n" ] && [ "$2" = "-l" ] || { echo "unexpected: $*"; exit 2; }
shift 2
if grep -qxF -- "$*" "`+filepath.Join(f.dir, "allowed")+`"; then echo "$*"; exit 0; fi
echo "Sorry, user may not run sudo: $*"; exit 1
`, 0o755)
	t.Setenv("PATH", bindir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestSudoRules(t *testing.T) {
	f := newFixture(t)

	// Off: the panel runs as a user that needs no sudo.
	expect(t, Run(context.Background(), f.env), "sudo_rules", Skip)

	f.env.Mgr.Sudo = true
	f.env.Mgr.Systemd = true
	systemctl := filepath.Join(f.dir, "bin", "systemctl")
	write(t, systemctl, "#!/bin/sh\n", 0o755)
	f.env.Mgr.SystemctlBin = systemctl
	f.env.Mgr.ServiceName = "squid"

	var all []string
	for _, c := range f.env.Mgr.PrivilegedCommands() {
		all = append(all, c.String())
	}
	if len(all) != 7 {
		t.Fatalf("systemd mode should need 7 commands, got %d: %v", len(all), all)
	}

	fakeSudo(t, f, all)
	expect(t, Run(context.Background(), f.env), "sudo_rules", OK)

	// One rule missing: the check names exactly that command.
	fakeSudo(t, f, without(all, systemctl+" enable squid"))
	c := expect(t, Run(context.Background(), f.env), "sudo_rules", Fail)
	if !strings.Contains(c.Detail, "enable squid") || strings.Contains(c.Detail, "disable") {
		t.Errorf("detail should name only the missing command: %q", c.Detail)
	}

	// A rule that differs by one flag does not cover the command the panel runs.
	wrong := without(all, systemctl+" stop --no-block squid")
	wrong = append(wrong, systemctl+" stop squid")
	fakeSudo(t, f, wrong)
	c = expect(t, Run(context.Background(), f.env), "sudo_rules", Fail)
	if !strings.Contains(c.Detail, "stop --no-block squid") {
		t.Errorf("the --no-block variant is what the panel runs: %q", c.Detail)
	}

	// Nothing allowed: every command listed.
	fakeSudo(t, f, nil)
	c = expect(t, Run(context.Background(), f.env), "sudo_rules", Fail)
	if got := strings.Count(c.Detail, "Sorry"); got != 7 {
		t.Errorf("all 7 commands should be reported missing, got %d: %q", got, c.Detail)
	}
}

func TestPrivilegedCommandsMatchTheModeAndUnit(t *testing.T) {
	m := squid.NewManager("/x/squid.conf", "/usr/sbin/squid")
	m.SystemctlBin = "/usr/bin/systemctl"
	m.ServiceName = "squid-custom"

	m.Systemd = true
	got := commandLines(m)
	for _, want := range []string{
		"/usr/bin/systemctl start squid-custom",
		"/usr/bin/systemctl reload squid-custom",
		"/usr/bin/systemctl stop --no-block squid-custom",
		"/usr/bin/systemctl restart --no-block squid-custom",
		"/usr/bin/systemctl enable squid-custom",
		"/usr/bin/systemctl disable squid-custom",
		"/usr/sbin/squid -k rotate",
	} {
		if !contains(got, want) {
			t.Errorf("systemd mode is missing %q (have %v)", want, got)
		}
	}

	m.Systemd = false
	got = commandLines(m)
	for _, want := range []string{"/usr/sbin/squid", "/usr/sbin/squid -k check", "/usr/sbin/squid -k shutdown", "/usr/sbin/squid -k reconfigure", "/usr/sbin/squid -k rotate"} {
		if !contains(got, want) {
			t.Errorf("direct mode is missing %q (have %v)", want, got)
		}
	}
	for _, l := range got {
		if strings.Contains(l, "systemctl") {
			t.Errorf("direct mode should not use systemctl: %q", l)
		}
	}
}

func commandLines(m *squid.Manager) []string {
	var out []string
	for _, c := range m.PrivilegedCommands() {
		out = append(out, c.String())
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func without(list []string, drop string) []string {
	var out []string
	for _, x := range list {
		if x != drop {
			out = append(out, x)
		}
	}
	return out
}

func TestOverallStatusIsTheWorst(t *testing.T) {
	f := newFixture(t)

	e := f.env
	e.HtpasswdBin = "not-installed-anywhere" // warn
	r := Run(context.Background(), e)
	if r.Status != Warn || r.Summary.Warn != 1 || r.Summary.Fail != 0 {
		t.Errorf("one warning: got %s %+v", r.Status, r.Summary)
	}

	e.BlacklistPath = filepath.Join(f.dir, "missing.txt") // fail
	r = Run(context.Background(), e)
	if r.Status != Fail || r.Summary.Fail != 1 || r.Summary.Warn != 1 {
		t.Errorf("a failure outranks a warning: got %s %+v", r.Status, r.Summary)
	}
}

func TestACrashingOrSlowCheckDoesNotBreakTheReport(t *testing.T) {
	f := newFixture(t)

	c := runOne(context.Background(), f.env, spec{"boom", "x", func(context.Context, Env) (Status, string) {
		panic("kaboom")
	}})
	if c.Status != Fail || !strings.Contains(c.Detail, "kaboom") || c.ID != "boom" {
		t.Errorf("panic should become a failed check: %+v", c)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c = runOne(ctx, f.env, spec{"slow", "x", func(context.Context, Env) (Status, string) { return OK, "" }})
	if c.Status != Fail || c.Detail != "timed out" {
		t.Errorf("a check that ran past its deadline must not report ok: %+v", c)
	}
}

func TestRootIsFlagged(t *testing.T) {
	f := newFixture(t)
	c := find(t, Run(context.Background(), f.env), "panel_user")
	want := OK
	if os.Geteuid() == 0 {
		want = Warn
	}
	if c.Status != want {
		t.Errorf("panel_user = %s, want %s for euid %d", c.Status, want, os.Geteuid())
	}
}

func TestConfigDrift(t *testing.T) {
	f := newFixture(t)

	// No history: nothing to compare with, so the check does not apply.
	expect(t, Run(context.Background(), f.env), "config_drift", Skip)

	conn, err := db.Open(filepath.Join(f.dir, "drift.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	f.env.Mgr.SetHistory(squid.NewSQLHistory(conn))
	if err := f.env.Mgr.EnsureBaseline(); err != nil {
		t.Fatal(err)
	}
	expect(t, Run(context.Background(), f.env), "config_drift", OK)

	// Someone edits squid.conf by hand.
	write(t, f.env.Mgr.ConfPath, goodConf+"# by hand\n", 0o644)
	c := expect(t, Run(context.Background(), f.env), "config_drift", Warn)
	if !strings.Contains(c.Detail, "+1 -0") || !strings.Contains(c.Detail, "#1") {
		t.Errorf("detail should carry the line counts and the known version: %q", c.Detail)
	}

	if err := f.env.Mgr.AcceptDrift(); err != nil {
		t.Fatal(err)
	}
	expect(t, Run(context.Background(), f.env), "config_drift", OK)

	// A config the panel cannot read is reported, not hidden.
	os.Remove(f.env.Mgr.ConfPath)
	expect(t, Run(context.Background(), f.env), "config_drift", Warn)
}

func TestAuthCacheTTL(t *testing.T) {
	f := newFixture(t)
	setConf := func(extra string) { write(t, f.env.Mgr.ConfPath, goodConf+extra, 0o644) }
	auth := "auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd\n"

	setConf("")
	expect(t, Run(context.Background(), f.env), "auth_cache_ttl", Skip) // no proxy auth: not applicable

	for _, tc := range []struct {
		name, conf string
		want       Status
	}{
		{"unset: squid's own default of 2 hours", auth, Warn},
		{"the legacy 2 hours", auth + "auth_param basic credentialsttl 2 hours\n", Warn},
		{"just over the limit", auth + "auth_param basic credentialsttl 11 minutes\n", Warn},
		{"exactly the limit", auth + "auth_param basic credentialsttl 10 minutes\n", OK},
		{"the panel's default", auth + "auth_param basic credentialsttl 1 minute\n", OK},
		{"seconds", auth + "auth_param basic credentialsttl 30 seconds\n", OK},
		{"a day", auth + "auth_param basic credentialsttl 1 day\n", Warn},
		{"the last setting wins", auth + "auth_param basic credentialsttl 2 hours\nauth_param basic credentialsttl 1 minute\n", OK},
		{"a commented-out line is ignored", auth + "# auth_param basic credentialsttl 30 seconds\n", Warn},
		{"a trailing comment is ignored", auth + "auth_param basic credentialsttl 1 minute # short\n", OK},
		{"an unreadable value counts as the default", auth + "auth_param basic credentialsttl soon\n", Warn},
		{"another scheme's setting does not count", auth + "auth_param digest credentialsttl 1 minute\n", Warn},
	} {
		setConf(tc.conf)
		if c := find(t, Run(context.Background(), f.env), "auth_cache_ttl"); c.Status != tc.want {
			t.Errorf("%s: %s (%q), want %s", tc.name, c.Status, c.Detail, tc.want)
		}
	}

	// The value shown is the one squid.conf really has, in every unit the parser knows.
	for _, v := range []string{"1 week", "3 days", "2 hours", "5 minutes", "45 seconds"} {
		setConf(auth + "auth_param basic credentialsttl " + v + "\n")
		if c := find(t, Run(context.Background(), f.env), "auth_cache_ttl"); !strings.Contains(c.Detail, v) {
			t.Errorf("detail for %q should show it: %q", v, c.Detail)
		}
	}

	setConf(auth + "auth_param basic credentialsttl 2 hours\n")
	c := find(t, Run(context.Background(), f.env), "auth_cache_ttl")
	if !strings.Contains(c.Detail, "2 hours") || !strings.Contains(c.Detail, "keeps working") {
		t.Errorf("detail should name the value and the consequence: %q", c.Detail)
	}
}
