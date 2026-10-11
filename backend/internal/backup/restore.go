package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"squidadmin/backend/internal/secret"
	"squidadmin/backend/internal/squid"
)

// Archive is a backup that was read and checked.
type Archive struct {
	Manifest Manifest
	files    map[string][]byte
	// dbPath is the database copy, unpacked to a temporary file so it can be
	// attached. Close removes it.
	dbPath string
}

// Close removes the temporary files of the archive.
func (a *Archive) Close() {
	if a.dbPath != "" {
		os.RemoveAll(filepath.Dir(a.dbPath))
	}
}

// InvalidError means the file is not a usable backup; Msg says why.
type InvalidError struct{ Msg string }

func (e *InvalidError) Error() string { return "not a usable backup: " + e.Msg }

func invalid(format string, a ...any) error { return &InvalidError{fmt.Sprintf(format, a...)} }

// allowedMember reports whether name may appear in an archive. Anything else
// (absolute paths, "..", unknown files) makes the archive unusable: a restore
// writes only to fixed places.
func allowedMember(name string) bool {
	switch name {
	case nameManifest, nameDB, nameConf, namePasswd, nameBlacklist, nameKey:
		return true
	}
	return strings.HasPrefix(name, prefixLists) && listFileRe.MatchString(strings.TrimPrefix(name, prefixLists))
}

// Open reads an archive and checks it completely: known members only, each
// matching its checksum, a supported format, and a database that SQLite can
// open. Nothing on the server changes.
func (s *Service) Open(r io.Reader) (*Archive, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, invalid("not a .tar.gz file")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, invalid("damaged archive: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, invalid("unexpected entry %q", hdr.Name)
		}
		if !allowedMember(hdr.Name) {
			return nil, invalid("unexpected file %q", hdr.Name)
		}
		if _, dup := files[hdr.Name]; dup {
			return nil, invalid("%q appears twice", hdr.Name)
		}
		if hdr.Size > maxEntryBytes || len(files) >= maxArchiveFiles {
			return nil, invalid("too large")
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxEntryBytes+1))
		if err != nil {
			return nil, invalid("damaged archive: %v", err)
		}
		files[hdr.Name] = data
	}

	raw, ok := files[nameManifest]
	if !ok {
		return nil, invalid("no manifest.json (made by something other than this panel?)")
	}
	var man Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return nil, invalid("manifest.json cannot be read: %v", err)
	}
	if man.Format < 1 || man.Format > Format {
		return nil, invalid("made by a newer panel (format %d, this panel reads up to %d): update the panel first", man.Format, Format)
	}
	listed := map[string]bool{nameManifest: true}
	for _, f := range man.Files {
		data, ok := files[f.Name]
		if !ok {
			return nil, invalid("%s is missing", f.Name)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != f.SHA256 || int64(len(data)) != f.Size {
			return nil, invalid("%s is damaged (checksum does not match)", f.Name)
		}
		listed[f.Name] = true
	}
	for name := range files {
		if !listed[name] {
			return nil, invalid("%s is not listed in the manifest", name)
		}
	}
	if _, ok := files[nameDB]; !ok {
		return nil, invalid("no database")
	}
	if _, ok := files[nameConf]; !ok {
		return nil, invalid("no squid.conf")
	}

	a := &Archive{Manifest: man, files: files}
	if err := os.MkdirAll(s.paths.Dir, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(s.paths.Dir, ".restore-")
	if err != nil {
		return nil, err
	}
	a.dbPath = filepath.Join(dir, "panel.db")
	if err := os.WriteFile(a.dbPath, files[nameDB], 0o600); err != nil {
		a.Close()
		return nil, err
	}
	if err := checkDB(a.dbPath); err != nil {
		a.Close()
		return nil, invalid("the database in it cannot be read: %v", err)
	}
	delete(files, nameDB) // on disk now; no need to hold it twice
	return a, nil
}

func checkDB(path string) error {
	conn, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer conn.Close()
	var res string
	if err := conn.QueryRow(`PRAGMA quick_check`).Scan(&res); err != nil {
		return err
	}
	if res != "ok" {
		return errors.New(res)
	}
	return nil
}

// ----------------------------------------------------------------- tables

// What a restore puts back. Parents come before children: rows are inserted
// in this order and deleted in the reverse one.
var (
	configTables = []string{
		"ip_groups", "time_restrictions", "acl_objects", "access_rules", "blocklist_sources",
		"alert_config", "proxy_users", "user_groups", "user_group_members", "limit_rules", "client_config",
	}
	accountTables = []string{"users"}
	statsTables   = []string{"traffic_hour", "user_hour", "client_hour", "domain_hour", "domain_day", "who_domain_day", "stats_hourly", "denied_log"}
	// Never restored: login sessions, the audit log and the config history
	// (records of what happened here), and the runtime state of the log reader
	// and alerts (they describe this server's files and moments, not settings).
)

// Counts are the number of things of each kind, for "now" vs "backup".
type Counts struct {
	ProxyUsers     int `json:"proxy_users"`
	AccessRules    int `json:"access_rules"`
	ACLs           int `json:"acls"`
	Restrictions   int `json:"restrictions"`
	Blocklists     int `json:"blocklists"`
	Limits         int `json:"limits"`
	UserGroups     int `json:"user_groups"`
	IPGroups       int `json:"ip_groups"`
	BlockedDomains int `json:"blocked_domains"`
	PanelUsers     int `json:"panel_users"`
	StatsRows      int `json:"stats_rows"`
}

func countRows(q interface {
	QueryRow(string, ...any) *sql.Row
}, schema string) Counts {
	n := func(table string) int {
		var c int
		q.QueryRow(`SELECT COUNT(*) FROM ` + schema + table).Scan(&c)
		return c
	}
	return Counts{
		AccessRules: n("access_rules"), ACLs: n("acl_objects"), Restrictions: n("time_restrictions"),
		Blocklists: n("blocklist_sources"), Limits: n("limit_rules"), UserGroups: n("user_groups"),
		IPGroups: n("ip_groups"), PanelUsers: n("users"), StatsRows: statsHours(q, schema),
	}
}

// statsHours is how many hours of statistics a database holds, in the current
// layout or the one of earlier versions (stats_hourly).
func statsHours(q interface {
	QueryRow(string, ...any) *sql.Row
}, schema string) int {
	var n int
	q.QueryRow(`SELECT COUNT(*) FROM ` + schema + `traffic_hour`).Scan(&n)
	if n == 0 {
		q.QueryRow(`SELECT COUNT(DISTINCT hour) FROM ` + schema + `stats_hourly`).Scan(&n)
	}
	return n
}

// countLines counts the entries of a passwd or list file.
func countLines(data []byte) int {
	n := 0
	for _, l := range strings.Split(string(data), "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			n++
		}
	}
	return n
}

// Preview is what a restore of an archive would do.
type Preview struct {
	Manifest Manifest `json:"manifest"`
	Current  Counts   `json:"current"`
	Backup   Counts   `json:"backup"`
	// ConfAdded/ConfRemoved summarise how squid.conf would change.
	ConfAdded   int `json:"conf_added"`
	ConfRemoved int `json:"conf_removed"`
	// Problems make the restore impossible; each says why.
	Problems []string `json:"problems"`
}

// Preview checks an archive against this server and reports what restoring it
// would change. squid's parser checks the configuration; nothing is written.
func (s *Service) Preview(a *Archive) (Preview, error) {
	p := Preview{Manifest: a.Manifest, Problems: []string{}}
	p.Current = countRows(s.db, "")
	p.Current.ProxyUsers = countFile(s.paths.Passwd)
	p.Current.BlockedDomains = countFile(s.paths.Blacklist)

	bk, err := sql.Open("sqlite", "file:"+a.dbPath+"?mode=ro")
	if err != nil {
		return p, err
	}
	p.Backup = countRows(bk, "")
	bk.Close()
	p.Backup.ProxyUsers = countLines(a.files[namePasswd])
	p.Backup.BlockedDomains = countLines(a.files[nameBlacklist])

	current, err := os.ReadFile(s.paths.SquidConf)
	if err != nil {
		return p, err
	}
	p.ConfAdded, p.ConfRemoved = lineDelta(string(current), string(a.files[nameConf]))

	saved := a.Manifest.Paths
	for _, c := range []struct{ what, saved, here string }{
		{"squid.conf", saved.SquidConf, s.paths.SquidConf},
		{"proxy password file", saved.Passwd, s.paths.Passwd},
		{"blacklist", saved.Blacklist, s.paths.Blacklist},
		{"block list directory", saved.BlocklistDir, s.paths.BlocklistDir},
	} {
		if c.saved != c.here {
			p.Problems = append(p.Problems, fmt.Sprintf(
				"the %s is %s in the backup but %s on this server; squid.conf refers to it, so the backup cannot be used here as it is", c.what, c.saved, c.here))
		}
	}
	if len(p.Problems) == 0 {
		// squid opens the list files named in squid.conf while parsing, and they
		// are only put in place by the restore itself; checking them here would
		// fail for every newly added list. Restore checks with them in place.
		if err := s.conf.ValidateConfig(string(a.files[nameConf])); err != nil && !mentionsListFile(err.Error(), s.paths) {
			p.Problems = append(p.Problems, "squid does not accept the squid.conf in the backup: "+strings.TrimSpace(err.Error()))
		}
	}
	return p, nil
}

func mentionsListFile(msg string, paths Paths) bool {
	return strings.Contains(msg, paths.BlocklistDir) || strings.Contains(msg, paths.Blacklist) || strings.Contains(msg, paths.Passwd)
}

func countFile(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return countLines(data)
}

// lineDelta counts lines only in b (added) and only in a (removed).
func lineDelta(a, b string) (added, removed int) {
	count := map[string]int{}
	for _, l := range strings.Split(a, "\n") {
		count[l]++
	}
	for _, l := range strings.Split(b, "\n") {
		if count[l] > 0 {
			count[l]--
		} else {
			added++
		}
	}
	for _, n := range count {
		removed += n
	}
	return added, removed
}

// ----------------------------------------------------------------- restore

// Options choose the optional parts of a restore.
type Options struct {
	// PanelAccounts also restores the panel's own accounts and passwords.
	// Everyone is signed out afterwards (accounts and their ids change).
	PanelAccounts bool `json:"panel_accounts"`
	// Stats also restores the traffic statistics.
	Stats bool `json:"stats"`
}

// Result says what a restore did.
type Result struct {
	// SafetyBackup is the backup of the state before the restore.
	SafetyBackup string `json:"safety_backup"`
	// SignedOut is true when panel accounts were restored and every session
	// ended.
	SignedOut bool `json:"signed_out"`
	// ReloadError is set when the data is restored but squid could not be
	// reloaded with it.
	ReloadError string `json:"reload_error,omitempty"`
}

// fileChange is one managed file to be replaced, with what to put back if the
// restore has to be abandoned.
type fileChange struct {
	path    string
	data    []byte // nil: remove the file
	old     []byte
	existed bool
}

// Restore puts an archive's state back: files, database and squid.conf. It
// takes a backup of the current state first. A restore that fails before the
// database is changed leaves everything as it was.
func (s *Service) Restore(a *Archive, opts Options) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	p, err := s.Preview(a)
	if err != nil {
		return Result{}, err
	}
	if len(p.Problems) > 0 {
		return Result{}, invalid("%s", strings.Join(p.Problems, "; "))
	}

	safety, err := s.create(KindPreRestore)
	if err != nil {
		return Result{}, fmt.Errorf("could not back up the current state first, nothing was changed: %w", err)
	}
	res := Result{SafetyBackup: safety.Name}

	// 1. The files squid.conf refers to, so squid can check the new config.
	changes, err := s.fileChanges(a)
	if err != nil {
		return res, err
	}
	if err := applyFiles(changes); err != nil {
		revertFiles(changes)
		return res, fmt.Errorf("write the restored files: %w", err)
	}
	conf := string(a.files[nameConf])
	if err := s.conf.ValidateConfig(conf); err != nil {
		revertFiles(changes)
		return res, fmt.Errorf("squid does not accept the restored squid.conf, nothing was changed: %w", err)
	}

	// 2. The database, in one transaction.
	if err := s.restoreDB(a, opts); err != nil {
		revertFiles(changes)
		return res, fmt.Errorf("restore the database, nothing was changed: %w", err)
	}
	res.SignedOut = opts.PanelAccounts

	// 3. squid.conf, through the panel's own change path (validated, history).
	comment := fmt.Sprintf("restored from backup made %s (%s)", timeText(a.Manifest.CreatedAt), a.Manifest.Kind)
	if err := s.conf.Update(comment, func(string) (string, error) { return conf, nil }); err != nil {
		return res, fmt.Errorf("the data is restored but squid.conf could not be written (%v); to go back, restore %s", err, safety.Name)
	}
	if s.AfterRestore != nil {
		if err := s.AfterRestore(); err != nil {
			res.ReloadError = err.Error()
		}
	}
	return res, nil
}

func timeText(unix int64) string {
	return time.Unix(unix, 0).Format("2006-01-02 15:04")
}

func (s *Service) fileChanges(a *Archive) ([]fileChange, error) {
	var changes []fileChange
	add := func(path string, data []byte) {
		old, err := os.ReadFile(path)
		changes = append(changes, fileChange{path: path, data: data, old: old, existed: err == nil})
	}
	// A file the backup does not have did not exist then: an empty one is
	// equivalent for squid and htpasswd and keeps the file's owner and mode.
	for _, f := range []struct{ name, path string }{{namePasswd, s.paths.Passwd}, {nameBlacklist, s.paths.Blacklist}} {
		data := a.files[f.name]
		if data == nil {
			data = []byte{}
		}
		add(f.path, data)
	}

	want := map[string]bool{}
	for name, data := range a.files {
		if strings.HasPrefix(name, prefixLists) {
			l := strings.TrimPrefix(name, prefixLists)
			want[l] = true
			add(filepath.Join(s.paths.BlocklistDir, l), data)
		}
	}
	current, err := s.listFiles()
	if err != nil {
		return nil, err
	}
	for _, l := range current {
		if !want[l] {
			add(filepath.Join(s.paths.BlocklistDir, l), nil)
		}
	}
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].path < changes[j].path })
	return changes, nil
}

func applyFiles(changes []fileChange) error {
	for _, c := range changes {
		if c.data == nil {
			if err := os.Remove(c.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if c.existed && bytes.Equal(c.old, c.data) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
			return err
		}
		if err := squid.WriteFileAtomic(c.path, c.data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func revertFiles(changes []fileChange) {
	for _, c := range changes {
		if c.existed {
			squid.WriteFileAtomic(c.path, c.old, 0o644)
		} else {
			os.Remove(c.path)
		}
	}
}

// restoreDB replaces the restored tables with the backup's rows in one
// transaction. Only the columns both databases have are copied, so a backup
// from an older panel (fewer columns) restores with the defaults for the rest.
func (s *Service) restoreDB(a *Archive, opts Options) error {
	path := a.dbPath
	tables := append([]string{}, configTables...)
	if opts.PanelAccounts {
		tables = append(accountTables, tables...)
	}
	if opts.Stats {
		tables = append(tables, statsTables...)
	}

	ctx := context.Background()
	conn, err := s.db.Conn(ctx) // ATTACH is per connection
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `ATTACH DATABASE ? AS bk`, "file:"+path+"?mode=ro"); err != nil {
		return fmt.Errorf("open the backup database: %w", err)
	}
	defer conn.ExecContext(ctx, `DETACH DATABASE bk`)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Rows are swapped table by table; references only have to hold at the end.
	if _, err := tx.Exec(`PRAGMA defer_foreign_keys = ON`); err != nil {
		return err
	}

	if opts.PanelAccounts {
		// Sessions belong to accounts whose ids are about to change.
		if _, err := tx.Exec(`DELETE FROM main.sessions`); err != nil {
			return err
		}
	}
	for i := len(tables) - 1; i >= 0; i-- {
		if _, err := tx.Exec(`DELETE FROM main.` + tables[i]); err != nil {
			return fmt.Errorf("clear %s: %w", tables[i], err)
		}
	}
	for _, t := range tables {
		cols, err := commonColumns(tx, t)
		if err != nil {
			return err
		}
		if len(cols) == 0 {
			continue // the backup is older than this table: there was nothing in it
		}
		list := strings.Join(cols, ", ")
		if _, err := tx.Exec(`INSERT INTO main.` + t + ` (` + list + `) SELECT ` + list + ` FROM bk.` + t); err != nil {
			return fmt.Errorf("restore %s: %w", t, err)
		}
	}
	if err := s.reseal(tx, a, opts); err != nil {
		return err
	}
	if opts.PanelAccounts {
		var admins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM main.users WHERE role = 'admin' AND disabled = 0`).Scan(&admins); err != nil {
			return err
		}
		if admins == 0 {
			return errors.New("the backup has no active administrator account; restoring its panel accounts would lock everyone out")
		}
	}
	return tx.Commit()
}

// reseal moves the sealed secrets that came from the backup to this server's
// key: the backup's key opens them (its own server may have had another key),
// this server's seals them. Values from a backup made before secrets were
// sealed are plain and simply get sealed.
func (s *Service) reseal(tx *sql.Tx, a *Archive, opts Options) error {
	if s.Box == nil {
		return nil
	}
	from := s.Box
	if k := a.files[nameKey]; k != nil {
		b, err := secret.New(k)
		if err != nil {
			return fmt.Errorf("the key in the backup: %w", err)
		}
		from = b
	}
	if err := resealAlerts(tx, from, s.Box); err != nil {
		return err
	}
	if !opts.PanelAccounts {
		return nil
	}
	rows, err := tx.Query(`SELECT id, totp_secret FROM main.users WHERE totp_secret != ''`)
	if err != nil {
		return err
	}
	type row struct {
		id int64
		v  string
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.v); err != nil {
			rows.Close()
			return err
		}
		list = append(list, r)
	}
	rows.Close()
	for _, r := range list {
		v, err := secret.Reseal(r.v, from, s.Box)
		if err != nil {
			return fmt.Errorf("two-factor key of a panel account cannot be opened: %w", err)
		}
		if _, err := tx.Exec(`UPDATE main.users SET totp_secret = ? WHERE id = ?`, v, r.id); err != nil {
			return err
		}
	}
	return nil
}

// alertSecretPaths are the secret fields of the alert settings document.
var alertSecretPaths = [][2]string{{"telegram", "token"}, {"webhook", "url"}, {"email", "password"}}

// resealAlerts moves the alert channels' secrets in the restored settings to
// this server's key. The document is handled generically, so the backup
// package does not depend on the alert code.
func resealAlerts(tx *sql.Tx, from, to *secret.Box) error {
	var raw string
	err := tx.QueryRow(`SELECT config FROM main.alert_config WHERE id = 1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return fmt.Errorf("alert settings in the backup: %w", err)
	}
	for _, p := range alertSecretPaths {
		sect, ok := doc[p[0]].(map[string]any)
		if !ok {
			continue
		}
		v, ok := sect[p[1]].(string)
		if !ok || v == "" {
			continue
		}
		nv, err := secret.Reseal(v, from, to)
		if err != nil {
			return fmt.Errorf("alert %s %s cannot be opened: %w", p[0], p[1], err)
		}
		sect[p[1]] = nv
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE main.alert_config SET config = ? WHERE id = 1`, string(out))
	return err
}

// commonColumns lists the columns of table that exist both here and in the
// backup (empty when the backup does not have the table).
func commonColumns(tx *sql.Tx, table string) ([]string, error) {
	cols := func(schema string) (map[string]bool, []string, error) {
		rows, err := tx.Query(`SELECT name FROM pragma_table_info(?, ?)`, table, schema)
		if err != nil {
			return nil, nil, err
		}
		defer rows.Close()
		set := map[string]bool{}
		var order []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				return nil, nil, err
			}
			set[n] = true
			order = append(order, n)
		}
		return set, order, rows.Err()
	}
	_, here, err := cols("main")
	if err != nil {
		return nil, err
	}
	there, _, err := cols("bk")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range here {
		if there[c] {
			out = append(out, `"`+c+`"`)
		}
	}
	return out, nil
}
