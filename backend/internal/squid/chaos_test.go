package squid

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Failure scenarios: what the panel does when the world misbehaves. Each test
// states the guarantee the administrator relies on.

// TestTwoEditorsSavingFromTheSameBaseDoNotSilentlyOverwriteEachOther: the raw
// editor loads the whole file and saves the whole file, so without a check the
// second save discards the first admin's work without a word.
func TestTwoEditorsSavingFromTheSameBaseDoNotSilentlyOverwriteEachOther(t *testing.T) {
	bin, _ := writeFakeSquid(t)
	path := newConf(t, driftBase)
	m := NewManager(path, bin)
	m.SetHistory(newTestHistory(t))
	if err := m.EnsureBaseline(); err != nil {
		t.Fatal(err)
	}

	// Both admins open the editor at the same moment and see the same revision.
	current, _ := m.ReadConfig()
	rev := Revision(current)

	// Admin A saves first.
	a := current + "# admin A was here\n"
	if err := m.WriteConfigIfMatch(rev, a); err != nil {
		t.Fatalf("the first save must go through: %v", err)
	}

	// Admin B saves from the now stale copy.
	b := current + "# admin B was here\n"
	err := m.WriteConfigIfMatch(rev, b)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale save must be refused with ErrConflict, got %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != a {
		t.Errorf("A's work must still be on disk:\n%s", got)
	}
}

func TestSavingWithTheCurrentRevisionWorksAndWithNoRevisionKeepsTheOldBehaviour(t *testing.T) {
	bin, _ := writeFakeSquid(t)
	path := newConf(t, driftBase)
	m := NewManager(path, bin)

	// No revision given (older client, scripts): plain replace, as before.
	if err := m.WriteConfigIfMatch("", driftBase+"# 1\n"); err != nil {
		t.Fatal(err)
	}
	cur, _ := m.ReadConfig()
	if err := m.WriteConfigIfMatch(Revision(cur), cur+"# 2\n"); err != nil {
		t.Fatalf("saving from the current revision: %v", err)
	}
	if got, _ := os.ReadFile(path); !strings.HasSuffix(string(got), "# 1\n# 2\n") {
		t.Errorf("unexpected content:\n%s", got)
	}
}

func TestRevisionChangesWithAnyChangeAndOnlyThen(t *testing.T) {
	if Revision("a\n") != Revision("a\n") {
		t.Error("the same text must give the same revision")
	}
	for _, other := range []string{"a", "a\n\n", "A\n", "b\n", ""} {
		if Revision("a\n") == Revision(other) {
			t.Errorf("revision did not change for %q", other)
		}
	}
	if len(Revision("x")) < 12 {
		t.Error("revision is too short to be trusted")
	}
}

// A hand-edited config that squid rejects must not trap the panel: changes are
// refused with squid's own message (nothing is written), but going back to a
// known good version still works, because the version being written is valid.
func TestABrokenConfigOnDiskCanStillBeRevertedFromTheHistory(t *testing.T) {
	m, h, path := driftManager(t, driftBase)
	known := versions(t, h)[0]
	dir := filepath.Dir(m.Bin)

	edit(t, path, driftBase+"THIS IS NOT VALID\n")
	touch(t, filepath.Join(dir, "fail_parse")) // squid now rejects every config that contains the junk line

	// An ordinary panel change is refused, and says why.
	err := m.Update("panel change", func(c string) (string, error) { return c + "# x\n", nil })
	if err == nil || !strings.Contains(err.Error(), "config validation failed") || !strings.Contains(err.Error(), "bad config") {
		t.Fatalf("want squid's message in the error, got %v", err)
	}
	if got, _ := os.ReadFile(path); !strings.Contains(string(got), "THIS IS NOT VALID") || strings.Contains(string(got), "# x") {
		t.Error("a refused change must not touch the file")
	}

	// The way out: restore the last known good version. The fake parser passes
	// configs without the junk line again once the marker file is gone, which is
	// what squid does for the restored (valid) content.
	os.Remove(filepath.Join(dir, "fail_parse"))
	if err := m.Restore(known.ID); err != nil {
		t.Fatalf("restoring a good version must work: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != driftBase {
		t.Errorf("file should be the known version again:\n%s", got)
	}
}

// If the disk refuses the write, the change fails cleanly: the file is intact,
// nothing reaches the history, and the panel is not left thinking a reload is pending.
func TestAFailedWriteLeavesFileHistoryAndPendingUntouched(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs an unprivileged user and POSIX permissions")
	}
	m, h, path := driftManager(t, driftBase)
	dir := filepath.Dir(path)
	before := len(versions(t, h))

	if err := os.Chmod(path, 0o444); err != nil { // file itself read-only ...
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil { // ... and the directory too: no way to write
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755); os.Chmod(path, 0o644) })

	err := m.Update("doomed", func(c string) (string, error) { return c + "# nope\n", nil })
	if err == nil || !strings.Contains(err.Error(), "write squid.conf") {
		t.Fatalf("want a clear write error, got %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != driftBase {
		t.Error("the file changed although the write failed")
	}
	if n := len(versions(t, h)); n != before {
		t.Errorf("a failed write must not create history entries (%d -> %d)", before, n)
	}
	if m.pending != nil {
		t.Error("nothing was written, so no reload can be pending")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".squidadmin-*")); len(left) != 0 {
		t.Errorf("temp files left behind: %v", left)
	}
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("a failed write is not drift: %+v", d)
	}
}

// failingHistory stands for the moment the panel dies (or the database
// misbehaves) between writing squid.conf and recording it.
type failingHistory struct{ *SQLHistory }

func (failingHistory) Save(string, string) error { return errors.New("database is locked") }

// The file is then ahead of the history. That is exactly what drift detection
// exists for: the next look shows it instead of pretending all is well.
func TestAWriteThatIsNotRecordedShowsUpAsDriftInsteadOfBeingLost(t *testing.T) {
	m, h, _ := driftManager(t, driftBase)
	m.SetHistory(failingHistory{h})

	if err := m.Update("panel change", func(c string) (string, error) { return c + "# unrecorded\n", nil }); err != nil {
		t.Fatalf("the change itself succeeded and must not be reported as failed: %v", err)
	}
	d := mustDrift(t, m)
	if !d.Detected || d.Added != 1 {
		t.Errorf("an unrecorded write must be visible as drift: %+v", d)
	}

	// Once the database is back, accepting closes the gap.
	m.SetHistory(h)
	if err := m.AcceptDrift(); err != nil {
		t.Fatal(err)
	}
	if d := mustDrift(t, m); d.Detected {
		t.Errorf("still drifted after accepting: %+v", d)
	}
}

// Worst case for a bad change: the reload fails AND the automatic rollback
// cannot write the old file back. The error must say both, so the
// administrator knows the config on disk is the bad one.
func TestWhenTheRollbackAlsoFailsTheErrorSaysSo(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs an unprivileged user and POSIX permissions")
	}
	m, _, path := driftManager(t, driftBase)
	m.VerifyDelay = 0
	dir := filepath.Dir(path)

	if err := m.Update("bad change", func(c string) (string, error) { return c + "# bad\n", nil }); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(filepath.Dir(m.Bin), "fail_reconfigure"))

	// Make the rollback impossible: the file cannot be replaced any more.
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755); os.Chmod(path, 0o644) })

	err := m.Reconfigure()
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "reconfigure failed") || !strings.Contains(err.Error(), "automatic rollback also failed") {
		t.Errorf("the error must report both failures: %v", err)
	}
	if strings.Contains(err.Error(), "previous config was restored") {
		t.Errorf("it must not claim a restore that did not happen: %v", err)
	}
}
