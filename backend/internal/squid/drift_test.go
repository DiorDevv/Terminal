package squid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const driftBase = "http_port 3128\nhttp_access allow localhost\nhttp_access deny all\n"

// driftManager is a manager with history whose baseline is the current file,
// i.e. a panel that has just started on a config it knows.
func driftManager(t *testing.T, conf string) (*Manager, *SQLHistory, string) {
	t.Helper()
	bin, _ := writeFakeSquid(t)
	path := newConf(t, conf)
	m := NewManager(path, bin)
	h := newTestHistory(t)
	m.SetHistory(h)
	if err := m.EnsureBaseline(); err != nil {
		t.Fatal(err)
	}
	return m, h, path
}

func mustDrift(t *testing.T, m *Manager) Drift {
	t.Helper()
	d, err := m.CheckDrift()
	if err != nil {
		t.Fatalf("CheckDrift: %v", err)
	}
	return d
}

func edit(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func versions(t *testing.T, h *SQLHistory) []Version {
	t.Helper()
	vs, err := h.List(50)
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

func TestNoDriftWithoutHistoryOrWhenHistoryIsEmpty(t *testing.T) {
	bin, _ := writeFakeSquid(t)
	m := NewManager(newConf(t, driftBase), bin)
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("no history: %+v", d)
	}
	m.SetHistory(newTestHistory(t)) // empty: nothing known yet
	if d := mustDrift(t, m); d.Detected || d.KnownID != 0 {
		t.Errorf("empty history: %+v", d)
	}
}

func TestNoDriftRightAfterTheBaselineAndAfterPanelChanges(t *testing.T) {
	m, _, _ := driftManager(t, driftBase)
	d := mustDrift(t, m)
	if d.Detected || d.KnownID == 0 {
		t.Fatalf("baseline: %+v", d)
	}

	if err := m.Update("panel change", func(c string) (string, error) { return c + "# added by the panel\n", nil }); err != nil {
		t.Fatal(err)
	}
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("a change made through the panel is not drift: %+v", d)
	}
}

func TestAnOutsideEditIsDetectedWithCounts(t *testing.T) {
	m, h, path := driftManager(t, driftBase)
	known := versions(t, h)[0]
	before := len(versions(t, h))

	edit(t, path, "http_port 3129\nhttp_access allow localhost\nhttp_access deny all\n# extra\n")
	d := mustDrift(t, m)
	if !d.Detected {
		t.Fatal("outside edit not detected")
	}
	if d.KnownID != known.ID || d.KnownAt != known.CreatedAt.Unix() {
		t.Errorf("should point at the version the panel knew: %+v vs %+v", d, known)
	}
	if d.Added != 2 || d.Removed != 1 {
		t.Errorf("counts +%d -%d, want +2 -1 (port line changed, comment added)", d.Added, d.Removed)
	}
	if d.ModifiedAt == 0 || time.Since(time.Unix(d.ModifiedAt, 0)) > time.Minute {
		t.Errorf("modified_at should be the file's mtime: %d", d.ModifiedAt)
	}
	if vs := versions(t, h); len(vs) != before || vs[0].ID != known.ID {
		t.Error("only looking must not write to the history")
	}
}

func TestATouchThatChangesNothingIsNotDrift(t *testing.T) {
	m, _, path := driftManager(t, driftBase)
	edit(t, path, driftBase) // same bytes, new mtime
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("identical content: %+v", d)
	}
}

func TestReorderingAloneIsStillDrift(t *testing.T) {
	m, _, path := driftManager(t, driftBase)
	edit(t, path, "http_access deny all\nhttp_access allow localhost\nhttp_port 3128\n")
	d := mustDrift(t, m)
	if !d.Detected || d.Added != 0 || d.Removed != 0 {
		t.Errorf("order matters in squid.conf, so reordering is drift with zero counts: %+v", d)
	}
}

func TestAcceptingMakesTheFileTheKnownState(t *testing.T) {
	m, h, path := driftManager(t, driftBase)
	outside := driftBase + "# by hand\n"
	edit(t, path, outside)

	if err := m.AcceptDrift(); err != nil {
		t.Fatal(err)
	}
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("still drifted after accepting: %+v", d)
	}
	vs := versions(t, h)
	if len(vs) != 2 || vs[0].Comment != commentAccepted {
		t.Fatalf("history should gain one 'accepted' entry: %+v", vs)
	}
	if got, _ := os.ReadFile(path); string(got) != outside {
		t.Error("accepting must not touch the file")
	}
	if v, _ := h.Get(vs[0].ID); v.Content != outside {
		t.Error("the accepted entry should hold the file's content")
	}

	// Accepting when nothing drifted adds nothing.
	if err := m.AcceptDrift(); err != nil {
		t.Fatal(err)
	}
	if n := len(versions(t, h)); n != 2 {
		t.Errorf("accept without drift added an entry (%d versions)", n)
	}
}

func TestAcceptNeedsAHistory(t *testing.T) {
	bin, _ := writeFakeSquid(t)
	m := NewManager(newConf(t, driftBase), bin)
	if err := m.AcceptDrift(); err == nil {
		t.Error("expected an error without a history")
	}
}

func TestAPanelChangeRecordsTheOutsideEditFirstAndKeepsIt(t *testing.T) {
	m, h, path := driftManager(t, driftBase)
	edit(t, path, driftBase+"# by hand\n")

	if err := m.Update("panel change", func(c string) (string, error) { return c + "# by the panel\n", nil }); err != nil {
		t.Fatal(err)
	}

	// The panel builds on what is on disk: the outside edit survives.
	got, _ := os.ReadFile(path)
	if !strings.Contains(string(got), "# by hand") || !strings.Contains(string(got), "# by the panel") {
		t.Errorf("both edits should be in the file:\n%s", got)
	}

	// History, newest first: panel change, the outside edit as its own entry, baseline.
	vs := versions(t, h)
	if len(vs) != 3 {
		t.Fatalf("want 3 versions, got %+v", vs)
	}
	if vs[0].Comment != "panel change" || vs[1].Comment != commentOutside {
		t.Errorf("order/comments wrong: %q, %q", vs[0].Comment, vs[1].Comment)
	}
	outside, _ := h.Get(vs[1].ID)
	if outside.Content != driftBase+"# by hand\n" {
		t.Errorf("the outside entry must hold the file as it was before the panel touched it:\n%s", outside.Content)
	}
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("after the panel change there is nothing left to accept: %+v", d)
	}
}

func TestRevertingAnOutsideEditGoesThroughRestoreAndKeepsItRecoverable(t *testing.T) {
	m, h, path := driftManager(t, driftBase)
	known := versions(t, h)[0]
	edit(t, path, driftBase+"# by hand\n")

	if err := m.Restore(known.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != driftBase {
		t.Errorf("the file should be back to the known version:\n%s", got)
	}
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("drift after reverting: %+v", d)
	}

	// The reverted edit is not lost: it is in the history and can be restored again.
	var outsideID int64
	for _, v := range versions(t, h) {
		if v.Comment == commentOutside {
			outsideID = v.ID
		}
	}
	if outsideID == 0 {
		t.Fatal("the reverted outside edit was not recorded")
	}
	if err := m.Restore(outsideID); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != driftBase+"# by hand\n" {
		t.Errorf("the outside edit should be restorable:\n%s", got)
	}
}

func TestARolledBackReloadIsNotDrift(t *testing.T) {
	m, _, _ := driftManager(t, driftBase)
	dir := filepath.Dir(m.Bin)
	m.VerifyDelay = 0

	if err := m.Update("bad change", func(c string) (string, error) { return c + "# bad\n", nil }); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(dir, "fail_reconfigure")) // one-shot: the new config cannot be loaded
	if err := m.Reconfigure(); err == nil {
		t.Fatal("expected the reload to fail and roll back")
	}
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("the automatic rollback writes history too, so it must not read as drift: %+v", d)
	}
}

func TestCheckDoesNotWaitForAChangeInProgress(t *testing.T) {
	m, _, path := driftManager(t, driftBase)
	edit(t, path, driftBase+"# looks like drift mid-change\n")

	m.mu.Lock() // a panel change (or a verified reload) is running
	done := make(chan Drift, 1)
	go func() {
		d, _ := m.CheckDrift()
		done <- d
	}()
	select {
	case d := <-done:
		if d.Detected {
			t.Errorf("mid-change the file is briefly ahead of the history: must not be reported: %+v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CheckDrift blocked on the manager lock")
	}
	m.mu.Unlock()

	if d := mustDrift(t, m); !d.Detected {
		t.Error("once the change is over the drift is real and must be reported")
	}
}

func TestUnreadableConfigIsAnError(t *testing.T) {
	m, _, path := driftManager(t, driftBase)
	os.Remove(path)
	if _, err := m.CheckDrift(); err == nil {
		t.Error("a missing squid.conf must surface as an error, not as 'no drift'")
	}
}

func TestLineDelta(t *testing.T) {
	cases := []struct {
		name, a, b     string
		added, removed int
	}{
		{"same", "a\nb\n", "a\nb\n", 0, 0},
		{"added", "a\n", "a\nb\nc\n", 2, 0},
		{"removed", "a\nb\nc\n", "a\n", 0, 2},
		{"replaced", "a\nb\n", "a\nx\n", 1, 1},
		{"duplicates count", "a\na\n", "a\n", 0, 1},
		{"extra duplicate", "a\n", "a\na\n", 1, 0},
		{"reorder only", "a\nb\nc\n", "c\nb\na\n", 0, 0},
		{"empty to text", "", "a\nb", 2, 1}, // "" is one empty line on the old side
		{"trailing newline", "a", "a\n", 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, r := lineDelta(tc.a, tc.b)
			if a != tc.added || r != tc.removed {
				t.Errorf("lineDelta = +%d -%d, want +%d -%d", a, r, tc.added, tc.removed)
			}
		})
	}
}
