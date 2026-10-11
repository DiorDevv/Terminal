package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"squidadmin/backend/internal/db"
	"squidadmin/backend/internal/secret"
	"squidadmin/backend/internal/squid"
)

type rig struct {
	t     *testing.T
	s     *Service
	conn  *sql.DB
	paths Paths
	bin   string // fake squid's directory: touching fail_parse there breaks parsing
	mgr   *squid.Manager
	after int
}

const conf0 = "http_port 3128\nhttp_access allow localhost\nhttp_access deny all\n"

func newRig(t *testing.T) *rig {
	t.Helper()
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	os.MkdirAll(filepath.Join(etc, "lists"), 0o755)
	p := Paths{
		DB:           filepath.Join(root, "data", "panel.db"),
		SquidConf:    filepath.Join(etc, "squid.conf"),
		Passwd:       filepath.Join(etc, "passwd"),
		Blacklist:    filepath.Join(etc, "blocked.txt"),
		BlocklistDir: filepath.Join(etc, "lists"),
		Dir:          filepath.Join(root, "data", "backups"),
	}
	os.WriteFile(p.SquidConf, []byte(conf0), 0o644)
	os.WriteFile(p.Passwd, []byte("alice:hash-a\nbob:hash-b\n"), 0o640)
	os.WriteFile(p.Blacklist, []byte(".example.com\n"), 0o644)
	os.WriteFile(filepath.Join(p.BlocklistDir, "1.txt"), []byte("# list 1\n.ads.example\n"), 0o644)

	bin := filepath.Join(root, "bin")
	os.MkdirAll(bin, 0o755)
	script := "#!/bin/sh\ndir=$(dirname \"$0\")\ncase \"$2\" in\n  parse) [ -f \"$dir/fail_parse\" ] && { echo \"FATAL: bad line\"; exit 1; }; exit 0;;\nesac\nexit 0\n"
	os.WriteFile(filepath.Join(bin, "squid"), []byte(script), 0o755)

	conn, err := db.Open(p.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	mgr := squid.NewManager(p.SquidConf, filepath.Join(bin, "squid"))
	mgr.SetHistory(squid.NewSQLHistory(conn))
	if err := mgr.EnsureBaseline(); err != nil {
		t.Fatal(err)
	}

	r := &rig{t: t, conn: conn, paths: p, bin: bin, mgr: mgr}
	r.s = NewService(conn, p, mgr, "test")
	r.s.AfterRestore = func() error { r.after++; return nil }

	r.exec(`INSERT INTO users (username, password_hash, role) VALUES ('admin', 'h-admin', 'admin')`)
	r.exec(`INSERT INTO sessions (token_hash, user_id, created_at, last_seen, expires_at) VALUES ('tok', 1, 1, 1, 9999999999)`)
	r.exec(`INSERT INTO acl_objects (name, type, acl_values) VALUES ('social', 'dstdomain', '[".facebook.com"]')`)
	r.exec(`INSERT INTO access_rules (position, action, terms) VALUES (1, 'deny', '[{"acl_id":1}]')`)
	r.exec(`INSERT INTO blocklist_sources (name, url) VALUES ('ads', 'https://lists.example/ads.txt')`)
	r.exec(`INSERT INTO ip_groups (name, members) VALUES ('office', '["10.0.0.0/24"]')`)
	r.exec(`INSERT INTO time_restrictions (name, domains, days, start_time, end_time, exempt_group_id) VALUES ('work', '[".youtube.com"]', '["M"]', '09:00', '18:00', 1)`)
	r.exec(`INSERT INTO stats_hourly VALUES (1, '10.0.0.5', 'alice', 'example.com', 3, 100, 1, 10, 0, 0)`)
	r.exec(`INSERT INTO audit_log (username, action) VALUES ('admin', 'before backup')`)
	return r
}

func (r *rig) exec(q string, args ...any) {
	r.t.Helper()
	if _, err := r.conn.Exec(q, args...); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
}

func (r *rig) count(table string) int {
	r.t.Helper()
	var n int
	if err := r.conn.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

func (r *rig) read(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func (r *rig) create(kind string) Stored {
	r.t.Helper()
	b, err := r.s.Create(kind)
	if err != nil {
		r.t.Fatalf("Create: %v", err)
	}
	return b
}

func (r *rig) open(name string) *Archive {
	r.t.Helper()
	p, err := r.s.Path(name)
	if err != nil {
		r.t.Fatal(err)
	}
	f, _ := os.Open(p)
	defer f.Close()
	a, err := r.s.Open(f)
	if err != nil {
		r.t.Fatalf("Open: %v", err)
	}
	r.t.Cleanup(a.Close)
	return a
}

// mess changes everything a backup covers, the way months of use would.
func (r *rig) mess() {
	r.exec(`DELETE FROM access_rules`)
	r.exec(`DELETE FROM acl_objects`)
	r.exec(`UPDATE time_restrictions SET exempt_group_id = NULL`)
	r.exec(`DELETE FROM ip_groups`)
	r.exec(`INSERT INTO limit_rules (name, kind, spec) VALUES ('slow', 'speed', '{}')`)
	r.exec(`DELETE FROM stats_hourly`)
	os.WriteFile(r.paths.Passwd, []byte("mallory:hash-m\n"), 0o640)
	os.Remove(r.paths.Blacklist)
	os.WriteFile(filepath.Join(r.paths.BlocklistDir, "1.txt"), []byte("changed\n"), 0o644)
	os.WriteFile(filepath.Join(r.paths.BlocklistDir, "7.txt"), []byte("a newer list\n"), 0o644)
	if err := r.mgr.Update("panel change", func(c string) (string, error) { return c + "cache_mem 64 MB\n", nil }); err != nil {
		r.t.Fatal(err)
	}
}

func TestBackupAndRestoreRoundTrip(t *testing.T) {
	r := newRig(t)
	b := r.create(KindManual)
	if !strings.HasSuffix(b.Name, "-manual.tar.gz") || b.Size == 0 {
		t.Fatalf("stored: %+v", b)
	}
	if fi, _ := os.Stat(filepath.Join(r.paths.Dir, b.Name)); fi.Mode().Perm() != 0o600 {
		t.Errorf("a backup holds password hashes and secrets: mode %v, want 0600", fi.Mode().Perm())
	}
	r.mess()
	r.exec(`INSERT INTO audit_log (username, action) VALUES ('admin', 'after backup')`)

	a := r.open(b.Name)
	p, err := r.s.Preview(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Problems) != 0 {
		t.Fatalf("problems: %v", p.Problems)
	}
	if p.Backup.AccessRules != 1 || p.Current.AccessRules != 0 || p.Backup.ProxyUsers != 2 || p.Current.ProxyUsers != 1 ||
		p.Backup.BlockedDomains != 1 || p.Current.BlockedDomains != 0 || p.Backup.Limits != 0 || p.Current.Limits != 1 {
		t.Errorf("counts: now %+v backup %+v", p.Current, p.Backup)
	}
	if p.ConfAdded != 0 || p.ConfRemoved != 1 {
		t.Errorf("conf delta +%d -%d, want +0 -1", p.ConfAdded, p.ConfRemoved)
	}

	res, err := r.s.Restore(a, Options{})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !strings.HasSuffix(res.SafetyBackup, "-pre-restore.tar.gz") || res.SignedOut {
		t.Errorf("result: %+v", res)
	}
	if r.after != 1 {
		t.Error("AfterRestore must run once")
	}

	for table, want := range map[string]int{"access_rules": 1, "acl_objects": 1, "ip_groups": 1, "limit_rules": 0, "blocklist_sources": 1} {
		if got := r.count(table); got != want {
			t.Errorf("%s: %d rows, want %d", table, got, want)
		}
	}
	var gid sql.NullInt64
	r.conn.QueryRow(`SELECT exempt_group_id FROM time_restrictions`).Scan(&gid)
	if !gid.Valid || gid.Int64 != 1 {
		t.Error("references between restored rows must survive")
	}
	if r.count("stats_hourly") != 0 {
		t.Error("statistics are only restored when asked for")
	}
	if r.count("sessions") != 1 || r.count("users") != 1 {
		t.Error("without panel accounts, nobody is signed out")
	}
	if r.count("audit_log") != 2 {
		t.Error("the audit log is a record of this server and is never rolled back")
	}

	if r.read(r.paths.Passwd) != "alice:hash-a\nbob:hash-b\n" || r.read(r.paths.Blacklist) != ".example.com\n" {
		t.Error("passwd / blacklist not restored")
	}
	if r.read(filepath.Join(r.paths.BlocklistDir, "1.txt")) != "# list 1\n.ads.example\n" {
		t.Error("block list not restored")
	}
	if _, err := os.Stat(filepath.Join(r.paths.BlocklistDir, "7.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a list the backup does not know belongs to a source that is gone now")
	}
	if r.read(r.paths.SquidConf) != conf0 {
		t.Error("squid.conf not restored")
	}
	latest, _ := r.mgr.History().Latest()
	if !strings.HasPrefix(latest.Comment, "restored from backup made ") {
		t.Errorf("history: %q", latest.Comment)
	}

	// The pre-restore backup really holds the state just before: restoring it
	// undoes the restore.
	undo := r.open(res.SafetyBackup)
	if _, err := r.s.Restore(undo, Options{Stats: true}); err != nil {
		t.Fatal(err)
	}
	if r.count("access_rules") != 0 || r.count("limit_rules") != 1 || !strings.Contains(r.read(r.paths.SquidConf), "cache_mem 64 MB") ||
		r.read(r.paths.Passwd) != "mallory:hash-m\n" {
		t.Error("restoring the safety backup must bring back the state before the restore")
	}
}

func TestBackupLeavesOutSessions(t *testing.T) {
	r := newRig(t)
	a := r.open(r.create(KindManual).Name)
	bk, _ := sql.Open("sqlite", "file:"+a.dbPath)
	defer bk.Close()
	var n int
	bk.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n)
	if n != 0 {
		t.Errorf("sessions must not be in a backup, found %d", n)
	}
	bk.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	if n != 1 {
		t.Error("accounts must be")
	}
}

func TestRestoreStatsWhenAsked(t *testing.T) {
	r := newRig(t)
	b := r.create(KindManual)
	r.exec(`DELETE FROM stats_hourly`)
	if _, err := r.s.Restore(r.open(b.Name), Options{Stats: true}); err != nil {
		t.Fatal(err)
	}
	if r.count("stats_hourly") != 1 {
		t.Error("stats not restored")
	}
}

func TestRestorePanelAccountsSignsEveryoneOut(t *testing.T) {
	r := newRig(t)
	b := r.create(KindManual)
	r.exec(`UPDATE users SET password_hash = 'changed'`)
	r.exec(`INSERT INTO users (username, password_hash, role) VALUES ('eve', 'h', 'admin')`)

	res, err := r.s.Restore(r.open(b.Name), Options{PanelAccounts: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.SignedOut || r.count("sessions") != 0 || r.count("users") != 1 {
		t.Errorf("result %+v, sessions %d, users %d", res, r.count("sessions"), r.count("users"))
	}
	var h string
	r.conn.QueryRow(`SELECT password_hash FROM users WHERE username = 'admin'`).Scan(&h)
	if h != "h-admin" {
		t.Error("account password not restored")
	}
}

func TestRestoreRefusesToLockEveryoneOut(t *testing.T) {
	r := newRig(t)
	r.exec(`UPDATE users SET disabled = 1`)
	b := r.create(KindManual)
	r.exec(`UPDATE users SET disabled = 0`)
	r.exec(`DELETE FROM access_rules`)

	_, err := r.s.Restore(r.open(b.Name), Options{PanelAccounts: true})
	if err == nil || !strings.Contains(err.Error(), "no active administrator") {
		t.Fatalf("got %v", err)
	}
	if r.count("access_rules") != 0 || r.count("sessions") != 1 {
		t.Error("a refused restore must not change the database")
	}
}

func TestRestoreRejectedBySquidChangesNothing(t *testing.T) {
	r := newRig(t)
	b := r.create(KindManual)
	r.mess()
	passwd, conf := r.read(r.paths.Passwd), r.read(r.paths.SquidConf)
	a := r.open(b.Name)

	os.WriteFile(filepath.Join(r.bin, "fail_parse"), nil, 0o644)
	p, _ := r.s.Preview(a)
	if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "squid does not accept") {
		t.Errorf("the preview must say squid rejects it: %v", p.Problems)
	}
	if _, err := r.s.Restore(a, Options{}); err == nil {
		t.Fatal("expected an error")
	}
	if r.count("access_rules") != 0 || r.count("limit_rules") != 1 {
		t.Error("database changed")
	}
	if r.read(r.paths.Passwd) != passwd || r.read(r.paths.SquidConf) != conf {
		t.Error("files changed")
	}
	if _, err := os.Stat(filepath.Join(r.paths.BlocklistDir, "7.txt")); err != nil {
		t.Error("a list file was removed")
	}
	if r.after != 0 {
		t.Error("nothing to reload")
	}
}

// When squid only fails because a list file is not there yet, the preview
// does not count that against the backup: the restore puts the file in place
// before squid checks again.
func TestPreviewToleratesListFilesTheRestoreCreates(t *testing.T) {
	r := newRig(t)
	b := r.create(KindManual)
	a := r.open(b.Name)
	script := "#!/bin/sh\ncase \"$2\" in parse) [ -f \"" + filepath.Join(r.paths.BlocklistDir, "1.txt") +
		"\" ] || { echo \"ERROR: cannot open " + filepath.Join(r.paths.BlocklistDir, "1.txt") + "\"; exit 1; };; esac\nexit 0\n"
	os.WriteFile(filepath.Join(r.bin, "squid"), []byte(script), 0o755)
	os.Remove(filepath.Join(r.paths.BlocklistDir, "1.txt"))

	p, _ := r.s.Preview(a)
	if len(p.Problems) != 0 {
		t.Fatalf("problems: %v", p.Problems)
	}
	if _, err := r.s.Restore(a, Options{}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
}

func TestPreviewRefusesDifferentPaths(t *testing.T) {
	r := newRig(t)
	b := r.create(KindManual)
	a := r.open(b.Name)
	r.s.paths.Passwd = "/elsewhere/passwd"
	p, _ := r.s.Preview(a)
	if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "proxy password file") {
		t.Fatalf("problems: %v", p.Problems)
	}
	if _, err := r.s.Restore(a, Options{}); err == nil {
		t.Fatal("must refuse")
	}
}

// ------------------------------------------------------- archives from outside

type tarEntry struct {
	name string
	data []byte
	typ  byte
}

func readEntries(t *testing.T, path string) []tarEntry {
	t.Helper()
	f, _ := os.Open(path)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var out []tarEntry
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		d, _ := io.ReadAll(tr)
		out = append(out, tarEntry{h.Name, d, h.Typeflag})
	}
}

func pack(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.data)), Typeflag: typ, ModTime: time.Now()})
		tw.Write(e.data)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// remanifest rewrites the manifest to match the entries (as a careful forger would).
func remanifest(t *testing.T, entries []tarEntry, edit func(*Manifest)) []tarEntry {
	t.Helper()
	var man Manifest
	json.Unmarshal(entries[0].data, &man)
	man.Files = nil
	for _, e := range entries[1:] {
		sum := sha256.Sum256(e.data)
		man.Files = append(man.Files, FileEntry{e.name, int64(len(e.data)), hex.EncodeToString(sum[:])})
	}
	if edit != nil {
		edit(&man)
	}
	entries[0].data, _ = json.Marshal(man)
	return entries
}

func TestOpenRejectsBadArchives(t *testing.T) {
	r := newRig(t)
	path, _ := r.s.Path(r.create(KindManual).Name)
	good := readEntries(t, path)
	if good[0].name != nameManifest {
		t.Fatal("manifest must come first")
	}
	clone := func() []tarEntry { return append([]tarEntry{}, good...) }

	cases := map[string][]byte{
		"not gzip":       []byte("hello"),
		"no manifest":    pack(t, clone()[1:]),
		"path traversal": pack(t, remanifest(t, append(clone(), tarEntry{name: "files/blocklists/../../../../etc/cron.d/x", data: []byte("x")}), nil)),
		"absolute path":  pack(t, remanifest(t, append(clone(), tarEntry{name: "/etc/passwd", data: []byte("x")}), nil)),
		"unknown file":   pack(t, remanifest(t, append(clone(), tarEntry{name: "files/evil.sh", data: []byte("x")}), nil)),
		"symlink":        pack(t, append(clone(), tarEntry{name: prefixLists + "9.txt", typ: tar.TypeSymlink})),
		"duplicate":      pack(t, append(clone(), good[1])),
		"unlisted file":  pack(t, append(clone(), tarEntry{name: prefixLists + "9.txt", data: []byte("x")})),
		"newer format":   pack(t, remanifest(t, clone(), func(m *Manifest) { m.Format = Format + 1 })),
		"tampered": func() []byte {
			e := clone()
			for i := range e {
				if e[i].name == namePasswd {
					e[i].data = []byte("root:owned\n")
				}
			}
			return pack(t, e)
		}(),
		"not a database": func() []byte {
			e := clone()
			for i := range e {
				if e[i].name == nameDB {
					e[i].data = []byte("this is not sqlite at all, not even close......................................................")
				}
			}
			return pack(t, remanifest(t, e, nil))
		}(),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			a, err := r.s.Open(bytes.NewReader(data))
			var inv *InvalidError
			if err == nil || !errors.As(err, &inv) {
				if a != nil {
					a.Close()
				}
				t.Fatalf("want InvalidError, got %v", err)
			}
		})
	}
	// None of them left temporary files behind.
	entries, _ := os.ReadDir(r.paths.Dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

// A backup made by an older panel lacks newer tables and columns; it still
// restores, with defaults for what it did not have.
func TestRestoreBackupFromAnOlderPanel(t *testing.T) {
	r := newRig(t)
	r.exec(`INSERT INTO limit_rules (name, kind, spec) VALUES ('slow', 'speed', '{}')`)
	path, _ := r.s.Path(r.create(KindManual).Name)
	entries := readEntries(t, path)

	tmp := filepath.Join(t.TempDir(), "old.db")
	for _, e := range entries {
		if e.name == nameDB {
			os.WriteFile(tmp, e.data, 0o600)
		}
	}
	old, _ := sql.Open("sqlite", "file:"+tmp)
	for _, q := range []string{`DROP TABLE limit_rules`, `ALTER TABLE acl_objects DROP COLUMN description`} {
		if _, err := old.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	old.Close()
	data, _ := os.ReadFile(tmp)
	for i := range entries {
		if entries[i].name == nameDB {
			entries[i].data = data
		}
	}
	archive := pack(t, remanifest(t, entries, nil))

	a, err := r.s.Open(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := r.s.Restore(a, Options{}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if r.count("limit_rules") != 0 || r.count("acl_objects") != 1 {
		t.Error("an older backup: no limits then, the ACL with a default description")
	}
}

// ------------------------------------------------------------------ storage

func TestStoredBackupsArePrunedByKind(t *testing.T) {
	r := newRig(t)
	r.s.KeepAuto = 2
	clock := time.Date(2026, 10, 1, 12, 0, 0, 0, time.Local)
	r.s.now = func() time.Time { return clock }
	for i := 0; i < 4; i++ {
		r.create(KindAuto)
		r.create(KindManual)
		clock = clock.Add(time.Hour)
	}
	list, _ := r.s.List()
	kinds := map[string]int{}
	for _, b := range list {
		kinds[b.Kind]++
	}
	if kinds[KindAuto] != 2 || kinds[KindManual] != 4 {
		t.Fatalf("kept %v; automatic ones are pruned, manual ones never", kinds)
	}
	if list[0].CreatedAt != clock.Add(-time.Hour).Unix() {
		t.Error("newest first")
	}
}

func TestPathOnlyAcceptsNamesThePanelWrites(t *testing.T) {
	r := newRig(t)
	for _, name := range []string{"../panel.db", "squidadmin-x-20260101-000000-manual.tar.gz/../../x", "x.tar.gz", "",
		"squidadmin-../../etc-20260101-000000-manual.tar.gz"} {
		if _, err := r.s.Path(name); err != ErrNotFound {
			t.Errorf("Path(%q) = %v", name, err)
		}
	}
	if err := r.s.Delete("../panel.db"); err != ErrNotFound {
		t.Error("delete must refuse too")
	}
	if _, err := os.Stat(r.paths.DB); err != nil {
		t.Fatal("database gone!")
	}
}

func TestAutomaticBackupIsDueOncePerInterval(t *testing.T) {
	r := newRig(t)
	clock := time.Date(2026, 10, 1, 12, 0, 0, 0, time.Local)
	r.s.now = func() time.Time { return clock }
	due := func() bool {
		d, err := r.s.autoDue(24 * time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if !due() {
		t.Fatal("no backup yet: due")
	}
	r.create(KindAuto)
	r.create(KindManual) // manual ones do not count
	clock = clock.Add(23 * time.Hour)
	if due() {
		t.Error("23 hours later: not due yet")
	}
	clock = clock.Add(time.Hour)
	if !due() {
		t.Error("24 hours later: due")
	}
}

func TestTwoBackupsInTheSameSecond(t *testing.T) {
	r := newRig(t)
	clock := time.Date(2026, 10, 1, 12, 0, 0, 0, time.Local)
	r.s.now = func() time.Time { return clock }
	a, b := r.create(KindPreRestore), r.create(KindPreRestore)
	if a.Name == b.Name || !strings.Contains(b.Name, "-20261001-120000_2-pre-restore.tar.gz") {
		t.Fatalf("names %s, %s", a.Name, b.Name)
	}
	list, _ := r.s.List()
	if len(list) != 2 || list[0].Kind != KindPreRestore || list[1].CreatedAt != clock.Unix() {
		t.Errorf("both listed with their time and kind: %+v", list)
	}
	r.open(b.Name) // and readable
}

// A backup restored on another server (another key file) keeps two-factor
// logins working: the key travels in the backup and the secrets are sealed
// again with the restoring server's key.
func TestRestoreOnAnotherServerResealsSecrets(t *testing.T) {
	r := newRig(t)
	keyA, _ := secret.LoadOrCreate(filepath.Join(t.TempDir(), "a.key"))
	keyB, _ := secret.LoadOrCreate(filepath.Join(t.TempDir(), "b.key"))
	r.s.Box = keyA
	sealed, _ := keyA.Seal("JBSWY3DPEHPK3PXP")
	r.exec(`UPDATE users SET totp_secret = ?, totp_enabled = 1`, sealed)
	b := r.create(KindManual)

	r.s.Box = keyB // "the other server"
	if _, err := r.s.Restore(r.open(b.Name), Options{PanelAccounts: true}); err != nil {
		t.Fatal(err)
	}
	var v string
	r.conn.QueryRow(`SELECT totp_secret FROM users`).Scan(&v)
	if got, err := keyB.Open(v); err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("the restoring server must open it with its own key: %q %v", got, err)
	}
	if _, err := keyA.Open(v); err == nil {
		t.Error("re-sealed, not copied")
	}
}

func TestBackupCarriesTheKey(t *testing.T) {
	r := newRig(t)
	k, _ := secret.LoadOrCreate(filepath.Join(t.TempDir(), "k"))
	r.s.Box = k
	a := r.open(r.create(KindManual).Name)
	if !bytes.Equal(a.files[nameKey], k.Key()) {
		t.Error("the key must be in the backup")
	}
}

func TestRestoreOnAnotherServerResealsAlertSecrets(t *testing.T) {
	r := newRig(t)
	keyA, _ := secret.LoadOrCreate(filepath.Join(t.TempDir(), "a.key"))
	keyB, _ := secret.LoadOrCreate(filepath.Join(t.TempDir(), "b.key"))
	r.s.Box = keyA
	tok, _ := keyA.Seal("123:telegram")
	pw, _ := keyA.Seal("smtp-pass")
	r.exec(`INSERT INTO alert_config (id, config) VALUES (1, ?)`,
		`{"telegram":{"enabled":true,"token":"`+tok+`","chat_id":"1"},"webhook":{"enabled":false,"url":""},"email":{"enabled":true,"password":"`+pw+`","to":[]}}`)
	b := r.create(KindManual)

	r.s.Box = keyB
	if _, err := r.s.Restore(r.open(b.Name), Options{}); err != nil {
		t.Fatal(err)
	}
	var raw string
	r.conn.QueryRow(`SELECT config FROM alert_config`).Scan(&raw)
	var doc struct {
		Telegram struct{ Token string }    `json:"telegram"`
		Email    struct{ Password string } `json:"email"`
	}
	json.Unmarshal([]byte(raw), &doc)
	if v, err := keyB.Open(doc.Telegram.Token); err != nil || v != "123:telegram" {
		t.Errorf("token: %q %v", v, err)
	}
	if v, err := keyB.Open(doc.Email.Password); err != nil || v != "smtp-pass" {
		t.Errorf("password: %q %v", v, err)
	}
	if !strings.Contains(raw, `"chat_id":"1"`) {
		t.Error("the rest of the document is kept")
	}
}
