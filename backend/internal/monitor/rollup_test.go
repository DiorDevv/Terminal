package monitor

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// A big backlog is written in chunks: each chunk commits its statistics with
// the position after it, so memory stays bounded and a crash between chunks
// neither loses nor double counts.
func TestBacklogIsWrittenInChunks(t *testing.T) {
	r := newRig(t)
	r.ing.chunk = 100
	var b strings.Builder
	for i := 0; i < 250; i++ {
		b.WriteString(logLine(base+int64(i), "10.0.0.1", "TCP_MISS", 200, 10, "GET", "http://a.example/", "alice"))
	}
	appendTo(t, r.path, b.String())

	var commits int
	r.conn.Exec(`CREATE TABLE commits (n INTEGER)`)
	r.conn.Exec(`CREATE TRIGGER count_commits AFTER UPDATE ON ingest_state BEGIN INSERT INTO commits VALUES (1); END`)
	r.conn.Exec(`CREATE TRIGGER count_first AFTER INSERT ON ingest_state BEGIN INSERT INTO commits VALUES (1); END`)

	if n := r.poll(t); n != 250 {
		t.Fatalf("counted %d", n)
	}
	r.conn.QueryRow(`SELECT COUNT(*) FROM commits`).Scan(&commits)
	if commits != 3 {
		t.Errorf("250 lines in chunks of 100 must take 3 writes, took %d", commits)
	}
	if got := r.totalRequests(t); got != 250 {
		t.Errorf("total %d", got)
	}
	if n := r.poll(t); n != 0 || r.totalRequests(t) != 250 {
		t.Error("nothing new: nothing counted again")
	}
}

func TestDeniedListKeepsOnlyTheNewestOfABigBacklog(t *testing.T) {
	r := newRig(t)
	var b strings.Builder
	for i := 0; i < 3*maxDeniedRows; i++ {
		b.WriteString(logLine(base+int64(i), "10.0.0.1", "TCP_DENIED", 403, 10, "GET", "http://bad.example/"+strconv.Itoa(i), ""))
	}
	appendTo(t, r.path, b.String())
	r.poll(t)
	var n int
	r.conn.QueryRow(`SELECT COUNT(*) FROM denied_log`).Scan(&n)
	if n != maxDeniedRows {
		t.Errorf("denied_log has %d rows, want %d", n, maxDeniedRows)
	}
	rows, _ := r.st.Denied(1)
	if len(rows) != 1 || rows[0].URL != "http://bad.example/"+strconv.Itoa(3*maxDeniedRows-1) {
		t.Errorf("the newest must be first: %+v", rows)
	}
	// Statistics still count every one of them.
	if s, _ := r.st.Summary("24h"); s.Denied != int64(3*maxDeniedRows) {
		t.Errorf("summary denied = %d", s.Denied)
	}
}

func TestOldStatisticsAreMovedOnce(t *testing.T) {
	r := newRig(t)
	hour := (base / 3600) * 3600
	for _, row := range []struct {
		client, user, domain     string
		req, bytes, hits, denied int64
	}{
		{"10.0.0.1", "alice", "a.example", 3, 300, 1, 0},
		{"10.0.0.1", "alice", "b.example", 1, 100, 0, 0},
		{"10.0.0.2", "", "a.example", 2, 200, 0, 1},
	} {
		r.conn.Exec(`INSERT INTO stats_hourly VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 0)`, hour, row.client, row.user, row.domain, row.req, row.bytes, row.hits, row.denied)
	}

	n, err := MigrateLegacyStats(r.conn)
	if err != nil || n != 3 {
		t.Fatalf("moved %d: %v", n, err)
	}
	s, _ := r.st.Summary("24h")
	if s.Requests != 6 || s.Bytes != 600 || s.Users != 1 || s.Clients != 2 || s.Domains != 2 || s.Denied != 1 {
		t.Errorf("after the move: %+v", s)
	}
	if top, _ := r.st.Top("24h", "domain", "requests", 1); len(top) != 1 || top[0].Key != "a.example" || top[0].Requests != 5 {
		t.Errorf("top domain: %+v", top)
	}
	var who int64
	r.conn.QueryRow(`SELECT requests FROM who_domain_day WHERE who = '10.0.0.2' AND domain = 'a.example'`).Scan(&who)
	if who != 2 {
		t.Errorf("who_domain_day: %d", who)
	}
	var left int
	r.conn.QueryRow(`SELECT COUNT(*) FROM stats_hourly`).Scan(&left)
	if left != 0 {
		t.Error("the old rows are removed")
	}
	if n, err := MigrateLegacyStats(r.conn); n != 0 || err != nil {
		t.Errorf("second run: %d %v", n, err)
	}

	// Never on top of current statistics (that would count twice).
	r.conn.Exec(`INSERT INTO stats_hourly VALUES (?, 'x', '', 'x.example', 1, 1, 0, 0, 0, 0)`, hour)
	if n, _ := MigrateLegacyStats(r.conn); n != 0 {
		t.Error("must not run while the current tables hold data")
	}
}

func TestPruneKeepsEachTableItsOwnTime(t *testing.T) {
	r := newRig(t)
	now := base + 7200
	r.ing.now = func() time.Time { return time.Unix(now, 0) }
	var b strings.Builder
	for _, age := range []int64{1, 10, 40, 100} { // days
		b.WriteString(logLine(now-age*86400, "10.0.0.1", "TCP_MISS", 200, 10, "GET", "http://a.example/", "alice"))
	}
	appendTo(t, r.path, b.String())
	r.poll(t)
	r.ing.SetDetailRetention(31 * 24 * time.Hour)
	if err := r.ing.Prune(90 * 24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	count := func(table string) (n int) {
		r.conn.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n)
		return
	}
	for table, want := range map[string]int{
		"traffic_hour": 3, "user_hour": 3, "client_hour": 3, "domain_day": 3, // 90 days
		"domain_hour":    1, // a week
		"who_domain_day": 2, // 31 days
	} {
		if got := count(table); got != want {
			t.Errorf("%s keeps %d rows, want %d", table, got, want)
		}
	}
}
