//go:build loadtest

package monitor

// Company-scale measurement, run by scripts/loadtest.sh (not part of go test
// ./...). It reads a log made by cmd/loadgen through the real ingest path,
// then copies the day's statistics back over LOADTEST_DAYS days to see how the
// reports behave once the database holds weeks of data.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"squidadmin/backend/internal/db"
)

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

func TestCompanyScale(t *testing.T) {
	logPath := os.Getenv("LOADTEST_LOG")
	if logPath == "" {
		t.Skip("LOADTEST_LOG is not set")
	}
	days := envInt("LOADTEST_DAYS", 30)
	dir := os.Getenv("LOADTEST_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	dbPath := filepath.Join(dir, "load.db")
	os.Remove(dbPath)
	conn, err := db.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	fi, _ := os.Stat(logPath)
	report := func(format string, a ...any) { fmt.Printf(format+"\n", a...) }
	report("log: %s (%.0f MB)", logPath, float64(fi.Size())/1e6)

	// --- 1. ingest, the way the panel does it (one poll catches up the whole file)
	ing := NewIngestor(conn, logPath)
	ing.backfill = fi.Size() + 1
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	peak := uint64(0)
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak {
					peak = m.HeapAlloc
				}
			}
		}
	}()
	t0 := time.Now()
	n, err := ing.Poll()
	took := time.Since(t0)
	close(stop)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	count := func(table string) (n int64) {
		conn.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n)
		return
	}
	report("ingest: %d lines in %s = %.0f lines/s; peak heap %.0f MB; denied list %d rows",
		n, took.Round(time.Millisecond), float64(n)/took.Seconds(), float64(peak)/1e6, count("denied_log"))
	conn.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	dayfi, _ := os.Stat(dbPath)
	report("one day: traffic_hour %d, user_hour %d, client_hour %d, domain_hour %d, domain_day %d, who_domain_day %d rows; database %.0f MB",
		count("traffic_hour"), count("user_hour"), count("client_hour"), count("domain_hour"), count("domain_day"), count("who_domain_day"), float64(dayfi.Size())/1e6)
	if err := ing.Prune(400 * 24 * time.Hour); err != nil {
		t.Fatal(err)
	}

	// --- 2. weeks of history: the same day copied back in time, within each
	// table's own retention (what the database holds in steady state)
	var lastHour, firstDay int64
	conn.QueryRow(`SELECT MAX(hour) FROM traffic_hour`).Scan(&lastHour)
	conn.QueryRow(`SELECT MIN(day) FROM domain_day`).Scan(&firstDay)
	t0 = time.Now()
	detailDays := envInt("LOADTEST_DETAIL_DAYS", 31)
	for d := 1; d < days; d++ {
		shift := int64(d) * 86400
		for _, q := range []string{
			`INSERT INTO traffic_hour SELECT hour - ?1, requests, bytes, hits, hit_bytes, denied, errors FROM traffic_hour WHERE hour > ?2`,
			`INSERT INTO user_hour SELECT hour - ?1, user, requests, bytes, hits, denied FROM user_hour WHERE hour > ?2`,
			`INSERT INTO client_hour SELECT hour - ?1, client, requests, bytes, hits, denied FROM client_hour WHERE hour > ?2`,
			`INSERT INTO domain_day SELECT day - ?1, domain, requests, bytes, hits, denied FROM domain_day WHERE day >= ?3`,
		} {
			if _, err := conn.Exec(q, shift, lastHour-86400, firstDay); err != nil {
				t.Fatal(err)
			}
		}
		if d < 8 {
			if _, err := conn.Exec(`INSERT INTO domain_hour SELECT hour - ?1, domain, requests, bytes, hits, denied FROM domain_hour WHERE hour > ?2`, shift, lastHour-86400); err != nil {
				t.Fatal(err)
			}
		}
		if d < detailDays {
			if _, err := conn.Exec(`INSERT INTO who_domain_day SELECT day - ?1, who, domain, requests, bytes, denied FROM who_domain_day WHERE day >= ?2`, shift, firstDay); err != nil {
				t.Fatal(err)
			}
		}
	}
	conn.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	dbfi, _ := os.Stat(dbPath)
	report("history: %d days (who-visited-what %d days), who_domain_day %d rows, database %.0f MB (filled in %s)",
		days, min(days, detailDays), count("who_domain_day"), float64(dbfi.Size())/1e6, time.Since(t0).Round(time.Second))

	// --- 3. the reports, as of the end of the last day
	st := NewStore(conn)
	st.now = func() time.Time { return time.Unix(lastHour+3600, 0) }
	timeIt := func(name string, fn func() error) {
		t0 := time.Now()
		if err := fn(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		report("  %-28s %8s", name, time.Since(t0).Round(time.Millisecond))
	}
	report("reports:")
	for _, r := range []string{"24h", "7d", "30d"} {
		r := r
		timeIt("summary "+r, func() error { _, err := st.Summary(r); return err })
		for _, by := range []string{"domain", "user", "client"} {
			by := by
			timeIt("top "+by+" "+r, func() error { _, err := st.Top(r, by, "bytes", 20); return err })
		}
	}
	timeIt("user bytes today (quotas)", func() error { _, err := st.UserBytesSince(lastHour - 10*3600); return err })
	timeIt("denied list", func() error { _, err := st.Denied(100); return err })
}
