package squid

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Re-applying the panel's configuration after squid.conf was replaced.
//
// The panel keeps its configuration inside squid.conf (marked blocks, stock
// lines it took over). When the whole file is swapped for another one, most
// often by a package upgrade where the administrator picked the maintainer's
// version, all of that disappears at once: proxy logins stop working, block
// rules and limits are gone, and squid keeps running as if nothing happened.
//
// Everything the panel wrote can be rebuilt: rules, restrictions, accounts and
// limits live in the database, and the rest (proxy authentication, LAN access,
// the settings form) can be read back from the last version the panel knew.
// The Reapplier detects a replaced file and puts it all back in one validated
// change, so a package upgrade costs the proxy users a few seconds instead of
// an outage that lasts until someone notices.

// commentReapplied starts the history comment of a re-apply.
const commentReapplied = "panel configuration re-applied: squid.conf was replaced outside the panel"

// ReapplyReport says what a re-apply did.
type ReapplyReport struct {
	// FromVersion is the history entry the lost configuration was read from.
	FromVersion int64 `json:"from_version"`
	// Restored names the parts that were put back, in the order applied.
	Restored []string `json:"restored"`
	// Skipped names parts that could not be rebuilt, with the reason.
	Skipped []string `json:"skipped,omitempty"`
	// Restarted is true when squid had to be restarted (not just reloaded)
	// because a restored setting needs it.
	Restarted bool `json:"restarted"`
}

// Reapplier owns the managers whose output lives in squid.conf.
type Reapplier struct {
	Conf         *Manager
	Blacklist    *BlacklistManager
	Users        *UserManager
	Restrictions *RestrictionManager
	Access       *AccessManager
	Policy       *UserPolicy

	// RestartTimeout bounds the verified restart some settings need.
	RestartTimeout time.Duration
	// Notify, if set, is told about every re-apply (alerts, audit).
	Notify func(ReapplyReport, error)

	mu sync.Mutex
	// lastStat and lastFailed keep the periodic check cheap and stop it from
	// retrying a re-apply that failed for the same file content.
	lastStat   string
	lastFailed [32]byte
}

// hasPanelMarks reports whether content still carries anything the panel puts
// only into files it manages: one of its marked blocks or a stock line it took
// over. A squid.conf that was edited by hand keeps these; one that was
// replaced wholesale has none.
func hasPanelMarks(content string) bool {
	for _, l := range strings.Split(content, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, managedBlockPrefix) || strings.HasPrefix(l, disabledPrefix) {
			return true
		}
	}
	return false
}

// automaticComments are history entries that record what happened to the
// file rather than a decision someone made about it. Looking for the version
// the panel last configured, these are stepped over: the old panel version,
// for instance, recorded a replaced file as an outside change and then added
// the blacklist lines to it on start-up.
var automaticComments = map[string]bool{
	commentOutside:               true,
	"blacklist directives added": true,
}

// reapplyLookback bounds how far back the history is searched.
const reapplyLookback = 50

// lostVersion finds the configuration a replaced squid.conf lost: the newest
// history entry made by a deliberate change. It returns ok=false when there is
// nothing to restore, including when the newest deliberate change itself left
// the file without panel content (someone chose that, so it is respected).
func (r *Reapplier) lostVersion() (Version, bool, error) {
	h := r.Conf.History()
	if h == nil {
		return Version{}, false, nil
	}
	list, err := h.List(reapplyLookback)
	if err != nil {
		return Version{}, false, err
	}
	for _, v := range list {
		if automaticComments[v.Comment] {
			continue
		}
		full, err := h.Get(v.ID)
		if err != nil {
			return Version{}, false, err
		}
		return full, hasPanelMarks(full.Content), nil
	}
	return Version{}, false, nil
}

// settingsOf reads back what the settings form had configured in content:
// every setting in the managed block, and every setting whose stock line was
// switched off without a replacement (removed through the form).
func settingsOf(content string) SettingsUpdate {
	lines := strings.Split(content, "\n")
	u := SettingsUpdate{Values: map[string][]string{}}
	for key, f := range scanSettings(lines) {
		if len(f.managed) > 0 {
			u.Values[key] = f.managed
		}
	}
	for _, l := range lines {
		if key := keyOfDisabled(l); key != "" {
			if _, set := u.Values[key]; !set {
				u.Values[key] = []string{}
			}
		}
	}
	return u
}

// CheckAndReapply re-applies the panel's configuration if squid.conf was
// replaced. It returns nil, nil when there was nothing to do.
func (r *Reapplier) CheckAndReapply() (*ReapplyReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Cheap path for the periodic check: the file has not changed since the
	// last look.
	if fi, err := os.Stat(r.Conf.ConfPath); err == nil {
		stat := fmt.Sprintf("%d/%d", fi.Size(), fi.ModTime().UnixNano())
		if stat == r.lastStat {
			return nil, nil
		}
		r.lastStat = stat
	}

	current, err := r.Conf.ReadConfig()
	if err != nil {
		return nil, err
	}
	if hasPanelMarks(current) {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(current))
	if sum == r.lastFailed {
		return nil, nil
	}
	lost, ok, err := r.lostVersion()
	if err != nil || !ok {
		return nil, err
	}

	rep, err := r.reapply(lost)
	if err != nil {
		r.lastFailed = sum
	}
	// The re-apply wrote the file; the next periodic look must not treat that
	// as a new change worth reading.
	if fi, statErr := os.Stat(r.Conf.ConfPath); statErr == nil {
		r.lastStat = fmt.Sprintf("%d/%d", fi.Size(), fi.ModTime().UnixNano())
	}
	if err == nil && len(rep.Restored) == 0 {
		return nil, nil
	}
	if r.Notify != nil {
		r.Notify(rep, err)
	}
	return &rep, err
}

type reapplyStep struct {
	name string
	edit func(string) (string, error)
	err  error // the step could not even be prepared
}

// reapply rebuilds the panel's configuration on top of the current file in a
// single change (one validation, one history entry) and makes squid use it.
func (r *Reapplier) reapply(lost Version) (ReapplyReport, error) {
	rep := ReapplyReport{FromVersion: lost.ID}
	var steps []reapplyStep

	// The order matches start-up: the deny blocks anchor on one another, and
	// the access rules and account blocks need the auth_param lines.
	if r.Blacklist != nil {
		steps = append(steps, reapplyStep{name: "blacklist", edit: r.Blacklist.ensureDirectivesIn})
	}
	if r.Users != nil && strings.Contains(lost.Content, authBlockMarker) {
		steps = append(steps, reapplyStep{name: "proxy authentication", edit: r.Users.ensureAuthIn})
	}
	if lanAllowedIn(lost.Content) {
		steps = append(steps, reapplyStep{name: "LAN access", edit: func(c string) (string, error) {
			return setLANIn(c, true), nil
		}})
	}
	settings := settingsOf(lost.Content)
	var restart bool
	if len(settings.Values) > 0 {
		steps = append(steps, reapplyStep{name: "settings", edit: func(c string) (string, error) {
			next, res, err := applySettings(c, settings)
			restart = res.RestartRequired
			return next, err
		}})
	}
	if r.Restrictions != nil {
		edit, err := r.Restrictions.render()
		steps = append(steps, reapplyStep{name: "time restrictions", edit: edit, err: err})
	}
	if r.Access != nil {
		edit, err := r.Access.render()
		steps = append(steps, reapplyStep{name: "access rules", edit: edit, err: err})
	}
	if r.Policy != nil {
		r.Policy.mu.Lock()
		defer r.Policy.mu.Unlock()
		edit, err := r.Policy.render()
		steps = append(steps, reapplyStep{name: "account limits", edit: edit, err: err})
	}

	comment := fmt.Sprintf("%s (e.g. a package upgrade); rebuilt from version #%d", commentReapplied, lost.ID)
	err := r.Conf.Update(comment, func(content string) (string, error) {
		rep.Restored, rep.Skipped = nil, nil
		for _, s := range steps {
			if s.err != nil {
				rep.Skipped = append(rep.Skipped, s.name+": "+s.err.Error())
				continue
			}
			next, err := s.edit(content)
			if err != nil {
				// One part that cannot be rebuilt (say, an access rule that
				// needs proxy logins that no longer exist) must not keep back
				// all the others.
				rep.Skipped = append(rep.Skipped, s.name+": "+err.Error())
				continue
			}
			if next != content {
				rep.Restored = append(rep.Restored, s.name)
			}
			content = next
		}
		return content, nil
	})
	if err != nil {
		return rep, err
	}
	if len(rep.Restored) == 0 {
		return rep, nil
	}
	sort.SliceStable(rep.Skipped, func(i, j int) bool { return rep.Skipped[i] < rep.Skipped[j] })

	if restart && contains(rep.Restored, "settings") {
		r.Conf.restartPendingSince.Store(time.Now().UnixNano())
		timeout := r.RestartTimeout
		if timeout == 0 {
			timeout = 150 * time.Second
		}
		rep.Restarted = true
		return rep, r.Conf.RestartVerified(timeout)
	}
	return rep, r.Conf.Reconfigure()
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Run checks for a replaced squid.conf every interval until stop closes.
func (r *Reapplier) Run(stop <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if _, err := r.CheckAndReapply(); err != nil && !errors.Is(err, ErrNoVersions) {
				log.Printf("re-apply: %v", err)
			}
		}
	}
}

// Summary is a one-line, human-readable account of a report for logs.
func (rep ReapplyReport) Summary() string {
	s := fmt.Sprintf("squid.conf was replaced outside the panel; re-applied from version #%d: %s",
		rep.FromVersion, strings.Join(rep.Restored, ", "))
	if len(rep.Skipped) > 0 {
		s += "; could not restore: " + strings.Join(rep.Skipped, "; ")
	}
	if rep.Restarted {
		s += " (squid restarted)"
	}
	return s
}
