// Package backup saves everything the panel manages into one archive and puts
// it back.
//
// An archive (.tar.gz) holds a consistent copy of the panel's database
// (without login sessions), squid.conf, the proxy password file, the blacklist
// and the downloaded block lists, plus a manifest with a checksum for each.
// Restoring is two-step: Preview opens and checks an archive and says what it
// would change; Restore applies it, after taking a backup of the current state
// so that a restore can itself be undone.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"squidadmin/backend/internal/secret"
	"squidadmin/backend/internal/squid"
)

// Format is the archive layout version this panel writes and reads.
const Format = 1

// Kinds of stored backups. Automatic and pre-restore ones are pruned; manual
// ones are kept until deleted.
const (
	KindManual     = "manual"
	KindAuto       = "auto"
	KindPreRestore = "pre-restore"
)

// Limits for reading an archive: a list file or the database can be large, but
// nothing the panel writes comes close to these.
const (
	maxEntryBytes   = 512 << 20
	maxArchiveFiles = 10000
)

// Archive member names.
const (
	nameManifest  = "manifest.json"
	nameDB        = "panel.db"
	nameConf      = "files/squid.conf"
	namePasswd    = "files/passwd"
	nameBlacklist = "files/blocked_sites.txt"
	// nameKey is the key that seals the secrets in the database copy: without
	// it a restore elsewhere could not open them (they are re-sealed with the
	// restoring server's own key).
	nameKey     = "secret.key"
	prefixLists = "files/blocklists/"
)

var (
	listFileRe   = regexp.MustCompile(`^[0-9]{1,12}\.txt$`)
	storedNameRe = regexp.MustCompile(`^squidadmin-[A-Za-z0-9.-]{1,64}-[0-9]{8}-[0-9]{6}(_[0-9]{1,3})?-(manual|auto|pre-restore)\.tar\.gz$`)
	stampRe      = regexp.MustCompile(`([0-9]{8}-[0-9]{6})(_[0-9]{1,3})?-(manual|auto|pre-restore)\.tar\.gz$`)
	hostSafeRe   = regexp.MustCompile(`[^A-Za-z0-9.-]+`)
)

// Paths are where the managed files live on this server.
type Paths struct {
	DB           string
	SquidConf    string
	Passwd       string
	Blacklist    string
	BlocklistDir string
	// Dir is where backups are stored on the server.
	Dir string
}

// FileEntry is one archive member as recorded in the manifest.
type FileEntry struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest describes an archive.
type Manifest struct {
	Format       int         `json:"format"`
	CreatedAt    int64       `json:"created_at"`
	Kind         string      `json:"kind"`
	PanelVersion string      `json:"panel_version"`
	Hostname     string      `json:"hostname"`
	Paths        SavedPaths  `json:"paths"`
	Files        []FileEntry `json:"files"`
}

// SavedPaths are the server paths the archive was made with. squid.conf names
// them, so a restore only makes sense where they are the same.
type SavedPaths struct {
	SquidConf    string `json:"squid_conf"`
	Passwd       string `json:"passwd"`
	Blacklist    string `json:"blacklist"`
	BlocklistDir string `json:"blocklist_dir"`
}

// Stored is a backup kept on the server.
type Stored struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	CreatedAt int64  `json:"created_at"`
	Kind      string `json:"kind"`
}

// Service makes, stores and restores backups.
type Service struct {
	db      *sql.DB
	paths   Paths
	conf    *squid.Manager
	version string
	host    string

	// KeepAuto and KeepPreRestore bound how many of those are kept.
	KeepAuto       int
	KeepPreRestore int
	// Box seals this server's secrets; the backup carries its key so the
	// sealed values in the database copy can be opened on restore.
	Box *secret.Box
	// AfterRestore runs once the restored files and data are in place: it
	// brings the generated parts of squid.conf in line (account limits depend
	// on today's usage) and reloads squid.
	AfterRestore func() error

	// mu allows one backup or restore at a time.
	mu  sync.Mutex
	now func() time.Time
}

func NewService(db *sql.DB, paths Paths, conf *squid.Manager, version string) *Service {
	host, _ := os.Hostname()
	host = strings.Trim(hostSafeRe.ReplaceAllString(host, "-"), "-.")
	if host == "" {
		host = "server"
	}
	if len(host) > 64 {
		host = host[:64]
	}
	return &Service{db: db, paths: paths, conf: conf, version: version, host: host,
		KeepAuto: 7, KeepPreRestore: 5, now: time.Now}
}

// ------------------------------------------------------------------ create

// Create makes a backup and stores it on the server.
func (s *Service) Create(kind string) (Stored, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.create(kind)
}

func (s *Service) create(kind string) (Stored, error) {
	if err := os.MkdirAll(s.paths.Dir, 0o700); err != nil {
		return Stored{}, fmt.Errorf("create backup directory: %w", err)
	}
	now := s.now()
	stamp := now.Format("20060102-150405")
	name := fmt.Sprintf("squidadmin-%s-%s-%s.tar.gz", s.host, stamp, kind)
	// Two in the same second (a restore undone right away) get a counter.
	for i := 2; fileExists(filepath.Join(s.paths.Dir, name)); i++ {
		if i > 999 {
			return Stored{}, errors.New("too many backups in one second")
		}
		name = fmt.Sprintf("squidadmin-%s-%s_%d-%s.tar.gz", s.host, stamp, i, kind)
	}
	final := filepath.Join(s.paths.Dir, name)

	tmp, err := os.CreateTemp(s.paths.Dir, ".backup-*")
	if err != nil {
		return Stored{}, fmt.Errorf("create backup file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := s.write(tmp, kind, now); err != nil {
		tmp.Close()
		return Stored{}, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return Stored{}, err
	}
	if err := tmp.Close(); err != nil {
		return Stored{}, err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return Stored{}, err
	}
	// Link, not rename: it fails instead of replacing a file made meanwhile.
	if err := os.Link(tmp.Name(), final); err != nil {
		return Stored{}, err
	}
	s.prune()

	fi, err := os.Stat(final)
	if err != nil {
		return Stored{}, err
	}
	return Stored{Name: name, Size: fi.Size(), CreatedAt: now.Unix(), Kind: kind}, nil
}

// member is one file going into an archive.
type member struct {
	name string
	data []byte
}

// write produces the archive for the current state into w.
func (s *Service) write(w io.Writer, kind string, now time.Time) error {
	dbData, err := s.snapshotDB()
	if err != nil {
		return err
	}
	members := []member{{nameDB, dbData}}
	if s.Box != nil {
		members = append(members, member{nameKey, s.Box.Key()})
	}

	conf, err := os.ReadFile(s.paths.SquidConf)
	if err != nil {
		return fmt.Errorf("read squid.conf: %w", err)
	}
	members = append(members, member{nameConf, conf})
	for _, f := range []struct{ name, path string }{{namePasswd, s.paths.Passwd}, {nameBlacklist, s.paths.Blacklist}} {
		data, err := os.ReadFile(f.path)
		if errors.Is(err, os.ErrNotExist) {
			continue // not created yet (no proxy users, nothing blocked)
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", f.path, err)
		}
		members = append(members, member{f.name, data})
	}
	lists, err := s.listFiles()
	if err != nil {
		return err
	}
	for _, l := range lists {
		data, err := os.ReadFile(filepath.Join(s.paths.BlocklistDir, l))
		if err != nil {
			return fmt.Errorf("read block list %s: %w", l, err)
		}
		members = append(members, member{prefixLists + l, data})
	}

	man := Manifest{
		Format: Format, CreatedAt: now.Unix(), Kind: kind, PanelVersion: s.version, Hostname: s.host,
		Paths: SavedPaths{SquidConf: s.paths.SquidConf, Passwd: s.paths.Passwd,
			Blacklist: s.paths.Blacklist, BlocklistDir: s.paths.BlocklistDir},
	}
	for _, m := range members {
		sum := sha256.Sum256(m.data)
		man.Files = append(man.Files, FileEntry{Name: m.name, Size: int64(len(m.data)), SHA256: hex.EncodeToString(sum[:])})
	}
	manData, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return err
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, m := range append([]member{{nameManifest, manData}}, members...) {
		hdr := &tar.Header{Name: m.name, Mode: 0o600, Size: int64(len(m.data)), ModTime: now, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(m.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// snapshotDB returns a consistent copy of the database without login sessions
// (they are of no use elsewhere and only widen what a leaked backup exposes).
func (s *Service) snapshotDB() ([]byte, error) {
	tmpDir, err := os.MkdirTemp(s.paths.Dir, ".snapshot-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	path := filepath.Join(tmpDir, "panel.db")

	if _, err := s.db.Exec(`VACUUM INTO ?`, path); err != nil {
		return nil, fmt.Errorf("copy the database: %w", err)
	}
	snap, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		return nil, err
	}
	_, err = snap.Exec(`DELETE FROM sessions; VACUUM;`)
	snap.Close()
	if err != nil {
		return nil, fmt.Errorf("strip sessions from the copy: %w", err)
	}
	return os.ReadFile(path)
}

// listFiles returns the block list files the panel manages, sorted.
func (s *Service) listFiles() ([]string, error) {
	entries, err := os.ReadDir(s.paths.BlocklistDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read block list directory: %w", err)
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && listFileRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// ------------------------------------------------------------------- stored

// List returns the stored backups, newest first.
func (s *Service) List() ([]Stored, error) {
	entries, err := os.ReadDir(s.paths.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return []Stored{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Stored{}
	for _, e := range entries {
		if !e.Type().IsRegular() || !storedNameRe.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Stored{Name: e.Name(), Size: fi.Size(), CreatedAt: createdAt(e.Name(), fi), Kind: kindOf(e.Name())})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].Name > out[j].Name
	})
	return out, nil
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func kindOf(name string) string {
	if m := stampRe.FindStringSubmatch(name); m != nil {
		return m[3]
	}
	return ""
}

// createdAt reads the time from the name (it survives copying the file around)
// and falls back to the modification time.
func createdAt(name string, fi os.FileInfo) int64 {
	if m := stampRe.FindStringSubmatch(name); m != nil {
		if t, err := time.ParseInLocation("20060102-150405", m[1], time.Local); err == nil {
			return t.Unix()
		}
	}
	return fi.ModTime().Unix()
}

// ErrNotFound means there is no stored backup by that name.
var ErrNotFound = errors.New("backup not found")

// Path returns the file of a stored backup. The name must be one the panel
// writes, so it can never point outside the backup directory.
func (s *Service) Path(name string) (string, error) {
	if !storedNameRe.MatchString(name) {
		return "", ErrNotFound
	}
	p := filepath.Join(s.paths.Dir, name)
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return "", ErrNotFound
	}
	return p, nil
}

// Delete removes a stored backup.
func (s *Service) Delete(name string) error {
	p, err := s.Path(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// prune keeps the newest KeepAuto automatic and KeepPreRestore pre-restore
// backups. Manual ones are never removed automatically.
func (s *Service) prune() {
	list, err := s.List()
	if err != nil {
		return
	}
	seen := map[string]int{}
	for _, b := range list {
		seen[b.Kind]++
		keep := 0
		switch b.Kind {
		case KindAuto:
			keep = s.KeepAuto
		case KindPreRestore:
			keep = s.KeepPreRestore
		default:
			continue
		}
		if seen[b.Kind] > keep {
			os.Remove(filepath.Join(s.paths.Dir, b.Name))
		}
	}
}

// autoDue reports whether the newest automatic backup is older than every
// (or there is none).
func (s *Service) autoDue(every time.Duration) (bool, error) {
	list, err := s.List()
	if err != nil {
		return false, err
	}
	for _, b := range list {
		if b.Kind == KindAuto {
			return s.now().Sub(time.Unix(b.CreatedAt, 0)) >= every, nil
		}
	}
	return true, nil
}

// RunAuto makes an automatic backup whenever the newest one is older than
// every, checking hourly, until stop closes.
func (s *Service) RunAuto(stop <-chan struct{}, every time.Duration, logf func(string, ...any)) {
	check := func() {
		due, err := s.autoDue(every)
		if err != nil {
			logf("backup: %v", err)
			return
		}
		if !due {
			return
		}
		if b, err := s.Create(KindAuto); err != nil {
			logf("backup: automatic backup failed: %v", err)
		} else {
			logf("backup: automatic backup %s (%d bytes)", b.Name, b.Size)
		}
	}
	// Not right at start-up: a panel that crash-loops must not fill the disk.
	first := time.NewTimer(5 * time.Minute)
	defer first.Stop()
	select {
	case <-stop:
		return
	case <-first.C:
		check()
	}
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			check()
		}
	}
}
