package squid

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
)

// Drift describes squid.conf having been changed by something other than the
// panel: someone editing it by hand, a package upgrade, another tool.
//
// The panel keeps every version it wrote (and every version it saw) in the
// history, so the newest history entry is "what the panel believes is on
// disk". If the file differs from it, the file was changed behind the panel's
// back.
type Drift struct {
	Detected bool `json:"detected"`
	// KnownID/KnownAt identify the version the panel last knew (0 when none).
	KnownID int64 `json:"known_id"`
	KnownAt int64 `json:"known_at"` // unix seconds
	// ModifiedAt is the config file's modification time, unix seconds.
	ModifiedAt int64 `json:"modified_at"`
	// Added and Removed count lines that differ from the known version.
	// Reordering alone leaves them at zero while Detected is still true.
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// Comments the panel gives the history entries it creates for outside changes.
const (
	commentOutside  = "changed outside the panel (recorded before the next panel change)"
	commentAccepted = "accepted a change made outside the panel"
)

// CheckDrift compares squid.conf on disk with the newest history entry. Without
// a history there is nothing to compare against, so it reports no drift.
//
// A change in progress holds the manager's lock: the file is then briefly ahead
// of the history, which would look like drift. In that case it answers "no
// drift" at once instead of waiting; the next check sees the settled state.
func (m *Manager) CheckDrift() (Drift, error) {
	if m.history == nil {
		return Drift{}, nil
	}
	if !m.mu.TryLock() {
		return Drift{}, nil
	}
	defer m.mu.Unlock()
	current, err := m.ReadConfig()
	if err != nil {
		return Drift{}, err
	}
	known, err := m.history.Latest()
	if errors.Is(err, ErrNoVersions) {
		return Drift{}, nil
	}
	if err != nil {
		return Drift{}, err
	}
	if known.Content == current {
		return Drift{KnownID: known.ID, KnownAt: known.CreatedAt.Unix()}, nil
	}

	d := Drift{Detected: true, KnownID: known.ID, KnownAt: known.CreatedAt.Unix()}
	if fi, err := os.Stat(m.ConfPath); err == nil {
		d.ModifiedAt = fi.ModTime().Unix()
	}
	d.Added, d.Removed = lineDelta(known.Content, current)
	return d, nil
}

// AcceptDrift makes the file as it is now the panel's known state, by saving it
// to the history. Nothing on disk changes. Use RestoreKnown to go back instead.
func (m *Manager) AcceptDrift() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.history == nil {
		return errors.New("config history is not enabled")
	}
	current, err := m.ReadConfig()
	if err != nil {
		return err
	}
	if err := m.history.Save(commentAccepted, current); err != nil {
		return fmt.Errorf("record the current config: %w", err)
	}
	return nil
}

// recordOutsideChange saves squid.conf to the history when it differs from the
// newest entry, before a panel change builds on top of it. It keeps the history
// a faithful timeline: the outside edit is its own entry, so the panel's change
// is not credited with it and the earlier state can still be restored. The
// caller must hold m.mu.
func (m *Manager) recordOutsideChange(current string) {
	if m.history == nil {
		return
	}
	known, err := m.history.Latest()
	if err != nil || known.Content == current {
		return // empty history (the baseline is taken at start-up) or nothing new
	}
	if err := m.history.Save(commentOutside, current); err != nil {
		log.Printf("warning: could not record a change made outside the panel: %v", err)
		return
	}
	log.Printf("squid.conf was changed outside the panel; recorded it in the history before applying the next change")
}

// lineDelta counts the lines present only in b (added) and only in a (removed),
// treating each text as a multiset of lines. It is a summary, not a diff.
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
