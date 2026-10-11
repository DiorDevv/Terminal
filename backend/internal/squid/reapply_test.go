package squid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"squidadmin/backend/internal/db"
)

// reapplyRig is a panel with every manager that writes into squid.conf, on a
// stock config, with one proxy account.
type reapplyRig struct {
	t    *testing.T
	r    *Reapplier
	conf string
	dir  string
	h    History

	notified []ReapplyReport
}

func newReapplyRig(t *testing.T) *reapplyRig {
	return newReapplyRigOn(t, stockConf)
}

// reapplyFakeSquid parses (failing on a fail_parse marker) and can be shut
// down and started again, so verified restarts work.
func reapplyFakeSquid(t *testing.T) (bin, dir string) {
	t.Helper()
	bin, dir = writeFakeSquid(t)
	script := `#!/bin/sh
dir=$(dirname "$0")
case "$2" in
  parse) [ -f "$dir/fail_parse" ] && { echo "bad config"; exit 1; }; exit 0;;
  shutdown) touch "$dir/stopped"; exit 0;;
  check) [ -f "$dir/stopped" ] && exit 1; exit 0;;
  reconfigure) exit 0;;
  "") rm -f "$dir/stopped"; touch "$dir/started"; exit 0;;
esac
exit 0
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, dir
}

func newReapplyRigOn(t *testing.T, stock string) *reapplyRig {
	t.Helper()
	bin, dir := reapplyFakeSquid(t)
	conf := newConf(t, stock)
	mgr := NewManager(conf, bin)
	mgr.SetHistory(newTestHistory(t))
	if err := mgr.EnsureBaseline(); err != nil {
		t.Fatal(err)
	}
	conn, err := db.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	passwd := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(passwd, []byte("bob:$apr1$abcdefgh$notarealhash\n"), 0o644)
	users := NewUserManager(passwd, "authenticated_users", "/usr/lib/squid/basic_ncsa_auth", fakeHtpasswd(t), mgr)
	access := NewAccessManager(conn, mgr, t.TempDir())

	rig := &reapplyRig{t: t, conf: conf, dir: dir, h: mgr.History()}
	rig.r = &Reapplier{
		Conf:         mgr,
		Blacklist:    NewBlacklistManager(filepath.Join(t.TempDir(), "blocked.txt"), "blocked_sites", mgr),
		Users:        users,
		Restrictions: NewRestrictionManager(conn, mgr),
		Access:       access,
		Policy:       NewUserPolicy(conn, mgr, users, func(int64) (map[string]int64, error) { return nil, nil }),
		Notify:       func(rep ReapplyReport, _ error) { rig.notified = append(rig.notified, rep) },
	}
	return rig
}

func (g *reapplyRig) text() string {
	g.t.Helper()
	b, err := os.ReadFile(g.conf)
	if err != nil {
		g.t.Fatal(err)
	}
	return string(b)
}

// configure sets the panel up the way an administrator would: blacklist,
// proxy logins, LAN access, a setting, a time restriction, an access rule and a
// disabled account.
func (g *reapplyRig) configure() {
	g.t.Helper()
	r := g.r
	must := func(err error) {
		g.t.Helper()
		if err != nil {
			g.t.Fatal(err)
		}
	}
	must(r.Blacklist.EnsureDirectives())
	must(r.Users.EnsureAuthDirectives())
	must(r.Conf.SetLANAllowed(true))
	_, err := r.Conf.ApplySettings(SettingsUpdate{Values: map[string][]string{
		"cache_mem": {"64 MB"}, "http_port": {"8080"}, "cache_dir": {"ufs /var/spool/squid 500 16 256"}}})
	must(err)
	_, err = r.Restrictions.Create(Restriction{Name: "work", Domains: []string{"youtube.com"},
		Days: []string{"M"}, StartTime: "09:00", EndTime: "18:00"})
	must(err)
	a, err := r.Access.CreateACL("social", "dstdomain", []string{".facebook.com"}, true, "")
	must(err)
	_, err = r.Access.CreateRule("deny", []RuleTerm{{ACLID: a.ID}}, "no social", 0, true)
	must(err)
	_, err = r.Policy.Update("bob", UserPatch{Disabled: bptr(true)})
	must(err)
}

// replace swaps squid.conf for the stock file, the way a package upgrade does
// when the maintainer's version is installed. The modification time is moved
// so the periodic check cannot mistake the file for the one it last saw.
func (g *reapplyRig) replace(content string) {
	g.t.Helper()
	edit(g.t, g.conf, content)
	later := time.Now().Add(time.Minute)
	os.Chtimes(g.conf, later, later)
}

func (g *reapplyRig) reapply() *ReapplyReport {
	g.t.Helper()
	rep, err := g.r.CheckAndReapply()
	if err != nil {
		g.t.Fatalf("CheckAndReapply: %v", err)
	}
	return rep
}

func TestReapplyRebuildsEverythingAfterThePackageReplacedTheConfig(t *testing.T) {
	g := newReapplyRig(t)
	g.configure()
	configured := g.text()

	g.replace(stockConf)
	rep := g.reapply()
	if rep == nil {
		t.Fatal("a replaced squid.conf must be re-applied")
	}

	got := g.text()
	if got != configured {
		t.Errorf("the rebuilt config must equal what the panel had configured\n--- had:\n%s\n--- got:\n%s", configured, got)
	}
	want := "blacklist,proxy authentication,LAN access,settings,time restrictions,access rules,account limits"
	if strings.Join(rep.Restored, ",") != want {
		t.Errorf("restored %v, want %s", rep.Restored, want)
	}
	if len(rep.Skipped) != 0 {
		t.Errorf("nothing should be skipped: %v", rep.Skipped)
	}
	if !rep.Restarted {
		t.Error("cache_dir needs a restart, not a reload")
	}
	if _, err := os.Stat(filepath.Join(g.dir, "started")); err != nil {
		t.Error("squid must have been started again")
	}
	if len(g.notified) != 1 {
		t.Errorf("the re-apply must be reported once, got %d", len(g.notified))
	}

	latest, _ := g.h.Latest()
	if !strings.HasPrefix(latest.Comment, commentReapplied) {
		t.Errorf("history must say what happened, got %q", latest.Comment)
	}
	vs, _ := g.h.List(10)
	if vs[1].Comment != commentOutside {
		t.Errorf("the replaced file must be kept in the history before the re-apply, got %q", vs[1].Comment)
	}

	// Done once; nothing more to do.
	if rep := g.reapply(); rep != nil {
		t.Errorf("second check must do nothing: %+v", rep)
	}
}

// The panel version deployed before this feature recorded the replaced file
// and then added the blacklist lines to it on start-up. The configuration it
// lost must still be found behind those automatic entries.
func TestReapplyLooksPastAutomaticEntries(t *testing.T) {
	g := newReapplyRig(t)
	g.configure()
	configured := g.text()

	g.replace(stockConf)
	if err := g.r.Blacklist.EnsureDirectives(); err != nil { // records the outside change first
		t.Fatal(err)
	}
	vs, _ := g.h.List(3)
	if vs[0].Comment != "blacklist directives added" || vs[1].Comment != commentOutside {
		t.Fatalf("setup: unexpected history %q, %q", vs[0].Comment, vs[1].Comment)
	}

	if rep := g.reapply(); rep == nil {
		t.Fatal("expected a re-apply")
	}
	if g.text() != configured {
		t.Error("the configuration from before the replacement must come back")
	}
}

func TestReapplyLeavesAHandEditedConfigAlone(t *testing.T) {
	g := newReapplyRig(t)
	g.configure()

	// Someone edits the file by hand and removes LAN access: the panel's marks
	// are still there, so this is a change to respect, not a lost config.
	edited := strings.Replace(g.text(), "\nhttp_access allow localnet\n", "\n", 1)
	g.replace(edited)

	if rep := g.reapply(); rep != nil {
		t.Fatalf("a hand edit must not be overwritten: %+v", rep)
	}
	if g.text() != edited {
		t.Error("file changed")
	}
}

func TestReapplyRespectsADeliberateReset(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(g *reapplyRig)
	}{
		{"accepted drift", func(g *reapplyRig) {
			g.replace(stockConf)
			if err := g.r.Conf.AcceptDrift(); err != nil {
				g.t.Fatal(err)
			}
		}},
		{"raw editor", func(g *reapplyRig) {
			if err := g.r.Conf.WriteConfig(stockConf); err != nil {
				g.t.Fatal(err)
			}
		}},
		{"restored an old version", func(g *reapplyRig) {
			if err := g.r.Conf.Restore(1); err != nil { // the baseline: stock
				g.t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newReapplyRig(t)
			g.configure()
			tc.do(g)
			before := g.text()
			if rep := g.reapply(); rep != nil {
				t.Fatalf("a deliberate reset must be respected: %+v", rep)
			}
			if g.text() != before {
				t.Error("file changed")
			}
		})
	}
}

func TestReapplyDoesNothingOnAFreshInstall(t *testing.T) {
	g := newReapplyRig(t) // history holds only the stock baseline
	if rep := g.reapply(); rep != nil {
		t.Fatalf("nothing was ever configured: %+v", rep)
	}
	if g.text() != stockConf {
		t.Error("file changed")
	}
}

func TestReapplyOnlyRestoresWhatWasConfigured(t *testing.T) {
	g := newReapplyRig(t)
	// Only a setting; no logins, no LAN, no rules.
	if err := g.r.Blacklist.EnsureDirectives(); err != nil { // the panel always adds these on start-up
		t.Fatal(err)
	}
	if _, err := g.r.Conf.ApplySettings(SettingsUpdate{Values: map[string][]string{"cache_mem": {"64 MB"}}}); err != nil {
		t.Fatal(err)
	}
	configured := g.text()

	g.replace(stockConf)
	rep := g.reapply()
	if rep == nil || strings.Join(rep.Restored, ",") != "blacklist,settings" {
		t.Fatalf("got %+v", rep)
	}
	if rep.Restarted {
		t.Error("cache_mem only needs a reload")
	}
	got := g.text()
	if strings.Contains(got, authBlockMarker) || strings.Contains(got, "\nhttp_access allow localnet") {
		t.Error("proxy authentication / LAN access were never enabled and must not appear")
	}
	if got != configured {
		t.Errorf("setting not restored:\n%s", got)
	}
}

// A removed stock line (setting cleared through the form) stays removed.
func TestReapplyKeepsARemovedSettingRemoved(t *testing.T) {
	g := newReapplyRigOn(t, stockConfWithDiskCache)
	if err := g.r.Blacklist.EnsureDirectives(); err != nil { // the panel always adds these on start-up
		t.Fatal(err)
	}
	if _, err := g.r.Conf.ApplySettings(SettingsUpdate{Values: map[string][]string{"dns_nameservers": {}}}); err != nil {
		t.Fatal(err)
	}
	configured := g.text()
	if !strings.Contains(configured, disabledPrefix+"dns_nameservers") {
		t.Fatalf("setup: dns_nameservers not switched off:\n%s", configured)
	}

	g.replace(stockConfWithDiskCache)
	if rep := g.reapply(); rep == nil {
		t.Fatal("expected a re-apply")
	}
	if g.text() != configured {
		t.Errorf("dns_nameservers must be switched off again:\n%s", g.text())
	}
}

func TestReapplyRejectedBySquidIsNotRetriedForTheSameFile(t *testing.T) {
	g := newReapplyRig(t)
	g.configure()
	g.replace(stockConf)

	touch(t, filepath.Join(g.dir, "fail_parse"))
	if _, err := g.r.CheckAndReapply(); err == nil {
		t.Fatal("expected the validation error")
	}
	if g.text() != stockConf {
		t.Fatal("a config squid rejects must never be written")
	}
	if len(g.notified) != 1 {
		t.Errorf("the failure must be reported, got %d reports", len(g.notified))
	}

	// The same file again (e.g. touched by logrotate): no retry, no new report.
	os.Remove(filepath.Join(g.dir, "fail_parse"))
	g.replace(stockConf)
	if rep, err := g.r.CheckAndReapply(); rep != nil || err != nil {
		t.Fatalf("must not retry for the same content: %+v %v", rep, err)
	}

	// A different file is a new situation and is tried again.
	g.replace(stockConf + "# changed\n")
	if rep := g.reapply(); rep == nil {
		t.Fatal("a new file must be re-applied")
	}
}

// One part that cannot be rebuilt does not hold back the others.
func TestReapplySkipsAPartThatCannotBeRebuilt(t *testing.T) {
	g := newReapplyRig(t)
	g.configure()
	g.replace(stockConf)

	// The auth block cannot come back (say the lost version is not trusted for
	// it): without auth_param lines the account block cannot be written.
	g.r.Users = nil
	rep := g.reapply()
	if rep == nil {
		t.Fatal("expected a re-apply")
	}
	if contains(rep.Restored, "account limits") || len(rep.Skipped) != 1 || !strings.HasPrefix(rep.Skipped[0], "account limits:") {
		t.Fatalf("expected only the account limits to be skipped: %+v", rep)
	}
	if !contains(rep.Restored, "access rules") || !strings.Contains(g.text(), accessBlockStart) {
		t.Error("the other parts must still be restored")
	}
}

func TestReapplyIgnoresAnUnchangedFile(t *testing.T) {
	g := newReapplyRig(t)
	g.configure()
	g.replace(stockConf)
	// Once the stat is remembered, an unchanged file is not even read.
	g.r.lastStat = ""
	if rep := g.reapply(); rep == nil {
		t.Fatal("expected a re-apply")
	}
	before := g.r.lastStat
	if rep := g.reapply(); rep != nil || g.r.lastStat != before {
		t.Fatal("unchanged file must be skipped")
	}
}

func TestHasPanelMarks(t *testing.T) {
	for in, want := range map[string]bool{
		stockConf: false,
		stockConf + accessBlockStart + "\n" + accessBlockEnd + "\n": true,
		stockConf + disabledPrefix + "http_port 3128\n":             true,
		stockConf + "# squidadmin was here\n":                       false,
		stockConf + "http_access allow localnet\n":                  false,
	} {
		if got := hasPanelMarks(in); got != want {
			t.Errorf("hasPanelMarks(...%q) = %v", in[len(stockConf):], got)
		}
	}
}
