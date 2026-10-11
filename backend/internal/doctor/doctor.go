// Package doctor checks that the machine the panel runs on is set up the way
// the panel needs: squid can be run and parsed, the files the panel writes are
// writable, the sudoers rule covers every privileged command, and so on.
//
// It exists because most "it doesn't work" reports are not bugs in the code but
// a mismatch with the environment (a read-only /etc under systemd's
// ProtectSystem, a sudoers rule one flag off, a log the service user can't
// read). Each check reports a plain technical fact in Detail; turning that into
// advice for a person is the interface's job, keyed by the stable check ID.
package doctor

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"squidadmin/backend/internal/monitor"
	"squidadmin/backend/internal/squid"
	"squidadmin/backend/internal/tlsserve"
)

type Status string

const (
	OK   Status = "ok"
	Warn Status = "warn" // works, but something is degraded or risky
	Fail Status = "fail" // a feature is broken or unsafe
	Skip Status = "skip" // does not apply in this setup
)

// Check is the outcome of one check.
type Check struct {
	ID     string `json:"id"`
	Group  string `json:"group"`
	Status Status `json:"status"`
	// Detail is a raw technical fact (a path, an error, a version); empty when
	// there is nothing to add.
	Detail string `json:"detail"`
}

type Summary struct {
	OK   int `json:"ok"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Skip int `json:"skip"`
}

type Report struct {
	// Status is the worst status among the checks (skip counts as ok).
	Status      Status  `json:"status"`
	Summary     Summary `json:"summary"`
	Checks      []Check `json:"checks"`
	GeneratedAt int64   `json:"generated_at"`
}

// Env is everything the checks look at.
type Env struct {
	Mgr *squid.Manager

	AccessLog     string
	LogDir        string
	PasswdPath    string
	BlacklistPath string
	BlocklistDir  string
	DBPath        string
	HtpasswdBin   string
	AuthHelper    string
	ManagerURL    string
	// DiskPaths are the filesystems whose free space matters.
	DiskPaths []string

	BindAddr     string
	CookieSecure bool
	// TLS is the certificate the panel serves itself; nil when it serves
	// plain HTTP.
	TLS tlsserve.Source
	// Now is the clock (tests); nil means time.Now.
	Now func() time.Time
}

// Disk usage thresholds, in percent used.
const (
	diskWarnPct = 85.0
	diskFailPct = 95.0
)

// systemdWritePaths are what `systemctl enable/disable` writes: unit symlinks
// under /etc/systemd/system and SysV links under /etc/rc*.d.
var systemdWritePaths = []string{
	"/etc/systemd/system",
	"/etc/rc0.d", "/etc/rc1.d", "/etc/rc2.d", "/etc/rc3.d",
	"/etc/rc4.d", "/etc/rc5.d", "/etc/rc6.d", "/etc/rcS.d",
}

// isReadOnly is a variable so tests can simulate a read-only /etc without root.
var isReadOnly = readOnlyMount

// diskUsage is a variable so tests can simulate a full disk.
var diskUsage = monitor.DiskUsage

type checkFn func(ctx context.Context, e Env) (Status, string)

type spec struct {
	id, group string
	run       checkFn
}

func specs() []spec {
	return []spec{
		{"squid_binary", "squid", checkSquidBinary},
		{"squid_running", "squid", checkSquidRunning},
		{"config_parses", "squid", checkConfigParses},
		{"config_blocks", "squid", checkConfigBlocks},
		{"config_drift", "squid", checkConfigDrift},
		{"auth_cache_ttl", "squid", checkAuthCacheTTL},
		{"sudo_rules", "access", checkSudoRules},
		{"autostart_writable", "access", checkAutostartWritable},
		{"panel_user", "access", checkPanelUser},
		{"config_writable", "files", checkConfigWritable},
		{"blacklist_file", "files", checkBlacklistFile},
		{"blocklist_dir", "files", checkBlocklistDir},
		{"passwd_file", "files", checkPasswdFile},
		{"access_log", "files", checkAccessLog},
		{"data_dir", "files", checkDataDir},
		{"htpasswd_bin", "tools", checkHtpasswd},
		{"auth_helper", "tools", checkAuthHelper},
		{"disk_space", "runtime", checkDisk},
		{"cache_manager", "runtime", checkCacheManager},
		{"panel_https", "panel", checkPanelHTTPS},
	}
}

// Run executes every check concurrently and returns them in a fixed order. A
// check that panics or overruns is reported as failed instead of taking the
// whole report down.
func Run(ctx context.Context, e Env) Report {
	list := specs()
	checks := make([]Check, len(list))

	var wg sync.WaitGroup
	for i, s := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			checks[i] = runOne(ctx, e, s)
		}()
	}
	wg.Wait()

	r := Report{Checks: checks, Status: OK, GeneratedAt: time.Now().Unix()}
	for _, c := range checks {
		switch c.Status {
		case OK:
			r.Summary.OK++
		case Warn:
			r.Summary.Warn++
		case Fail:
			r.Summary.Fail++
		case Skip:
			r.Summary.Skip++
		}
	}
	switch {
	case r.Summary.Fail > 0:
		r.Status = Fail
	case r.Summary.Warn > 0:
		r.Status = Warn
	}
	return r
}

func runOne(ctx context.Context, e Env, s spec) (c Check) {
	c = Check{ID: s.id, Group: s.group}
	defer func() {
		if p := recover(); p != nil {
			c.Status, c.Detail = Fail, fmt.Sprintf("check crashed: %v", p)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	c.Status, c.Detail = s.run(ctx, e)
	if err := ctx.Err(); err != nil && c.Status == OK {
		c.Status, c.Detail = Fail, "timed out"
	}
	return c
}

// ---------------------------------------------------------------- squid

func checkSquidBinary(_ context.Context, e Env) (Status, string) {
	v := e.Mgr.Version()
	if v == "" {
		return Fail, fmt.Sprintf("cannot run %q -v", e.Mgr.Bin)
	}
	return OK, v
}

func checkSquidRunning(_ context.Context, e Env) (Status, string) {
	st := e.Mgr.GetStatus()
	if !st.Running {
		return Warn, st.Detail
	}
	return OK, ""
}

func checkConfigParses(_ context.Context, e Env) (Status, string) {
	if err := e.Mgr.ValidateCurrent(); err != nil {
		return Fail, firstLines(err.Error(), 3)
	}
	return OK, ""
}

// checkConfigBlocks verifies the panel's marker blocks are properly paired.
// The panel finds its own sections by these markers; a stray or missing end
// marker would make it rewrite the wrong lines.
func checkConfigBlocks(_ context.Context, e Env) (Status, string) {
	content, err := e.Mgr.ReadConfig()
	if err != nil {
		return Fail, err.Error()
	}
	if problem := unbalancedBlocks(content); problem != "" {
		return Fail, problem
	}
	return OK, ""
}

// checkConfigDrift notices a squid.conf that was changed behind the panel's back
// (hand edit, package upgrade). Without a config history there is nothing to
// compare with, so it does not apply.
func checkConfigDrift(_ context.Context, e Env) (Status, string) {
	if e.Mgr.History() == nil {
		return Skip, "config history is not enabled"
	}
	d, err := e.Mgr.CheckDrift()
	if err != nil {
		return Warn, err.Error()
	}
	if d.Detected {
		return Warn, fmt.Sprintf("+%d -%d lines since version #%d", d.Added, d.Removed, d.KnownID)
	}
	return OK, ""
}

// maxAuthCacheTTL is the longest login cache time considered safe: squid remembers a
// successful proxy login that long, so a deleted account or a replaced password
// keeps working for that time, and a reload does not clear the cache.
const maxAuthCacheTTL = 10 * time.Minute

// squid's default when auth_param basic credentialsttl is not set.
const defaultAuthCacheTTL = 2 * time.Hour

func checkAuthCacheTTL(_ context.Context, e Env) (Status, string) {
	content, err := e.Mgr.ReadConfig()
	if err != nil {
		return Skip, err.Error()
	}
	ttl, text, hasAuth := credentialsTTL(content)
	if !hasAuth {
		return Skip, "proxy authentication is not configured"
	}
	if ttl > maxAuthCacheTTL {
		return Warn, "credentialsttl " + text + ": a deleted account or an old password keeps working that long"
	}
	return OK, "credentialsttl " + text
}

// credentialsTTL reads the login cache time squid.conf will use for basic
// authentication. hasAuth is false when no basic auth helper is configured. An
// unset or unreadable value counts as squid's default (2 hours).
func credentialsTTL(conf string) (ttl time.Duration, text string, hasAuth bool) {
	ttl, text = defaultAuthCacheTTL, "2 hours (squid's default)"
	for _, line := range strings.Split(conf, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "auth_param" || f[1] != "basic" {
			continue
		}
		switch f[2] {
		case "program":
			hasAuth = true
		case "credentialsttl":
			if d, ok := parseSquidDuration(f[3:]); ok {
				ttl, text = d, strings.Join(f[3:], " ")
			}
		}
	}
	return ttl, text, hasAuth
}

// parseSquidDuration reads squid's "<number> <unit>" time format for the common units.
func parseSquidDuration(f []string) (time.Duration, bool) {
	if len(f) != 2 {
		return 0, false
	}
	var n int
	if _, err := fmt.Sscanf(f[0], "%d", &n); err != nil || n < 0 {
		return 0, false
	}
	unit := map[string]time.Duration{
		"second": time.Second, "seconds": time.Second,
		"minute": time.Minute, "minutes": time.Minute,
		"hour": time.Hour, "hours": time.Hour,
		"day": 24 * time.Hour, "days": 24 * time.Hour,
		"week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour,
	}[f[1]]
	if unit == 0 {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

const (
	blockOpen  = "# --- squidadmin"
	blockClose = "# --- end squidadmin"
)

// unbalancedBlocks returns a description of the first marker problem, or "".
func unbalancedBlocks(conf string) string {
	open := 0 // line number of the block currently open, 0 = none
	for i, line := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(line)
		n := i + 1
		switch {
		case strings.HasPrefix(t, blockClose):
			if open == 0 {
				return fmt.Sprintf("line %d: end marker without a start", n)
			}
			open = 0
		case strings.HasPrefix(t, blockOpen):
			if open != 0 {
				return fmt.Sprintf("line %d: block started while the one from line %d is still open", n, open)
			}
			open = n
		}
	}
	if open != 0 {
		return fmt.Sprintf("line %d: block is never closed", open)
	}
	return ""
}

// --------------------------------------------------------------- access

func checkSudoRules(ctx context.Context, e Env) (Status, string) {
	if !e.Mgr.Sudo {
		return Skip, "SQUID_USE_SUDO is off"
	}
	cmds := e.Mgr.PrivilegedCommands()
	missing := make([]string, len(cmds))

	var wg sync.WaitGroup
	for i, c := range cmds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := e.Mgr.SudoAllows(ctx, c); err != nil {
				missing[i] = c.String() + " (" + err.Error() + ")"
			}
		}()
	}
	wg.Wait()

	var bad []string
	for _, m := range missing {
		if m != "" {
			bad = append(bad, m)
		}
	}
	if len(bad) > 0 {
		return Fail, strings.Join(bad, "; ")
	}
	return OK, fmt.Sprintf("%d commands", len(cmds))
}

// checkAutostartWritable finds the case where `systemctl enable squid` would
// fail even with a correct sudoers rule: the panel's unit runs with
// ProtectSystem=full (or strict), which mounts /etc read-only for the panel
// and the sudo commands it starts. It only matters for systemd hosts.
func checkAutostartWritable(_ context.Context, e Env) (Status, string) {
	if !e.Mgr.Systemd {
		return Skip, "squid is not managed through systemd"
	}
	var ro []string
	for _, p := range systemdWritePaths {
		if isReadOnly(p) {
			ro = append(ro, p)
		}
	}
	if len(ro) > 0 {
		return Fail, "read-only for the panel: " + strings.Join(ro, ", ")
	}
	return OK, ""
}

func checkPanelUser(_ context.Context, _ Env) (Status, string) {
	if os.Geteuid() == 0 {
		return Warn, "the panel process runs as root"
	}
	return OK, ""
}

// ---------------------------------------------------------------- files

func checkConfigWritable(_ context.Context, e Env) (Status, string) {
	path := e.Mgr.ConfPath
	if _, err := os.Stat(path); err != nil {
		return Fail, err.Error()
	}
	if err := dirWritable(filepath.Dir(path)); err == nil {
		return OK, ""
	}
	// Without the directory the panel falls back to rewriting the file in
	// place, which works but is not atomic: a crash could truncate it.
	if err := fileWritable(path); err == nil {
		return Warn, "only the file is writable, not its directory " + filepath.Dir(path)
	}
	return Fail, path + " is not writable by the panel"
}

func checkBlacklistFile(_ context.Context, e Env) (Status, string) {
	return checkListFile(e.BlacklistPath, Fail)
}

func checkPasswdFile(_ context.Context, e Env) (Status, string) {
	return checkListFile(e.PasswdPath, Warn)
}

// checkListFile checks a file the panel edits. missing is how bad it is for
// the file to be absent or read-only.
func checkListFile(path string, bad Status) (Status, string) {
	if path == "" {
		return Skip, "not configured"
	}
	if _, err := os.Stat(path); err != nil {
		return bad, err.Error()
	}
	if err := fileWritable(path); err != nil {
		if dirWritable(filepath.Dir(path)) == nil {
			return OK, ""
		}
		return bad, path + " is not writable by the panel"
	}
	return OK, ""
}

func checkBlocklistDir(_ context.Context, e Env) (Status, string) {
	if e.BlocklistDir == "" {
		return Skip, "not configured"
	}
	fi, err := os.Stat(e.BlocklistDir)
	if err != nil {
		// The panel creates it on first use if it may.
		if os.IsNotExist(err) && dirWritable(filepath.Dir(e.BlocklistDir)) == nil {
			return OK, "will be created on first use"
		}
		return Warn, err.Error()
	}
	if !fi.IsDir() {
		return Warn, e.BlocklistDir + " is not a directory"
	}
	if err := dirWritable(e.BlocklistDir); err != nil {
		return Warn, e.BlocklistDir + " is not writable by the panel"
	}
	return OK, ""
}

func checkAccessLog(_ context.Context, e Env) (Status, string) {
	f, err := os.Open(e.AccessLog)
	if err != nil {
		return Warn, err.Error()
	}
	f.Close()
	return OK, ""
}

// checkDataDir makes sure the panel's database folder is writable and closed
// to other users: it holds password hashes, session tokens and alert secrets.
func checkDataDir(_ context.Context, e Env) (Status, string) {
	dir := filepath.Dir(e.DBPath)
	fi, err := os.Stat(dir)
	if err != nil {
		return Fail, err.Error()
	}
	if err := dirWritable(dir); err != nil {
		return Fail, dir + " is not writable by the panel"
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return Warn, fmt.Sprintf("%s is open to other users (mode %04o)", dir, perm)
	}
	return OK, ""
}

// ---------------------------------------------------------------- tools

func checkHtpasswd(_ context.Context, e Env) (Status, string) {
	if _, err := exec.LookPath(e.HtpasswdBin); err != nil {
		return Warn, fmt.Sprintf("%q not found", e.HtpasswdBin)
	}
	return OK, ""
}

func checkAuthHelper(_ context.Context, e Env) (Status, string) {
	if e.AuthHelper == "" {
		return Skip, "not configured"
	}
	fi, err := os.Stat(e.AuthHelper)
	if err != nil {
		return Warn, err.Error()
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return Warn, e.AuthHelper + " is not executable"
	}
	return OK, ""
}

// -------------------------------------------------------------- runtime

func checkDisk(_ context.Context, e Env) (Status, string) {
	worst, detail := OK, ""
	for _, p := range e.DiskPaths {
		u, err := diskUsage(p)
		if err != nil {
			if worst == OK {
				worst, detail = Warn, err.Error()
			}
			continue
		}
		st := OK
		switch {
		case u.UsedPercent >= diskFailPct:
			st = Fail
		case u.UsedPercent >= diskWarnPct:
			st = Warn
		}
		if st != OK && (worst == OK || st == Fail) {
			worst = st
			detail = fmt.Sprintf("%s is %.0f%% full", p, u.UsedPercent)
		}
	}
	return worst, detail
}

// checkCacheManager reads squid's cache manager the way the live statistics do.
func checkCacheManager(ctx context.Context, e Env) (Status, string) {
	if e.ManagerURL == "" {
		return Skip, "not configured"
	}
	if !e.Mgr.GetStatus().Running {
		return Skip, "squid is not running"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.ManagerURL, nil)
	if err != nil {
		return Warn, err.Error()
	}
	resp, err := (&http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext}}).Do(req)
	if err != nil {
		return Warn, err.Error()
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return Warn, fmt.Sprintf("%s answered HTTP %d", e.ManagerURL, resp.StatusCode)
	}
	return OK, ""
}

// ---------------------------------------------------------------- panel

// checkPanelHTTPS warns when the panel is reachable from the network over
// plain HTTP: the session cookie and passwords then cross it unencrypted. A
// panel bound to loopback is assumed to sit behind a TLS reverse proxy.
// certWarnDays is how close to expiry a certificate gets a warning.
const certWarnDays = 14

func checkPanelHTTPS(_ context.Context, e Env) (Status, string) {
	if e.TLS != nil {
		now := time.Now()
		if e.Now != nil {
			now = e.Now()
		}
		info := e.TLS.Current()
		detail := fmt.Sprintf("serves HTTPS itself (%s certificate, valid until %s, SHA-256 %s)",
			info.Mode, info.NotAfter.Format("2006-01-02"), info.Fingerprint)
		switch left := info.NotAfter.Sub(now); {
		case left <= 0:
			return Fail, "the TLS certificate expired on " + info.NotAfter.Format("2006-01-02") + "; " + detail
		case left < certWarnDays*24*time.Hour:
			return Warn, fmt.Sprintf("the TLS certificate expires in %d days; %s", int(left.Hours()/24), detail)
		}
		return OK, detail
	}
	if e.CookieSecure {
		return OK, ""
	}
	if ip := net.ParseIP(e.BindAddr); ip != nil && ip.IsLoopback() {
		return OK, "listens on " + e.BindAddr + " (behind a reverse proxy)"
	}
	if e.BindAddr == "localhost" {
		return OK, "listens on localhost (behind a reverse proxy)"
	}
	listen := e.BindAddr
	if listen == "" {
		listen = "all interfaces"
	}
	return Warn, "plain HTTP on " + listen
}

// -------------------------------------------------------------- helpers

// dirWritable reports whether the panel can create files in dir, by creating
// and removing one (permission bits alone miss read-only mounts and ACLs).
func dirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".squidadmin-check-*")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

// fileWritable reports whether path can be opened for writing. Opening with
// O_WRONLY and no O_TRUNC leaves the contents untouched.
func fileWritable(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

func firstLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
