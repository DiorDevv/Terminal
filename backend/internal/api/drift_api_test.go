package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"squidadmin/backend/internal/auth"
	"squidadmin/backend/internal/squid"
)

type driftBody struct {
	Detected bool  `json:"detected"`
	KnownID  int64 `json:"known_id"`
	Added    int   `json:"added"`
	Removed  int   `json:"removed"`
}

func getDrift(t *testing.T, e *env, cookie string) driftBody {
	t.Helper()
	w := e.do(req{method: "GET", path: "/api/squid/drift", cookie: cookie})
	if w.Code != http.StatusOK {
		t.Fatalf("GET /squid/drift: %d %s", w.Code, w.Body)
	}
	var d driftBody
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDriftEndpointsAreAdminOnly(t *testing.T) {
	e := newEnv(t)
	sessions := map[string]string{
		"viewer":   e.user("vera", auth.RoleViewer),
		"operator": e.user("olga", auth.RoleOperator),
	}
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/squid/drift"}, {"POST", "/api/squid/drift/accept"},
	} {
		if w := e.do(req{method: tc.method, path: tc.path}); w.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a session: %d, want 401", tc.method, tc.path, w.Code)
		}
		for name, cookie := range sessions {
			if w := e.do(req{method: tc.method, path: tc.path, cookie: cookie, body: map[string]any{}}); w.Code != http.StatusForbidden {
				t.Errorf("%s %s as %s: %d, want 403 (it exposes the config's history)", tc.method, tc.path, name, w.Code)
			}
		}
	}
}

func TestDriftDetectAcceptAndRevert(t *testing.T) {
	e := newEnv(t)
	admin := e.user("adam", auth.RoleAdmin)
	e.mgr.SetHistory(squid.NewSQLHistory(e.conn))
	if err := e.mgr.EnsureBaseline(); err != nil {
		t.Fatal(err)
	}

	base := getDrift(t, e, admin)
	if base.Detected || base.KnownID == 0 {
		t.Fatalf("fresh baseline: %+v", base)
	}

	// Someone edits the file behind the panel's back.
	onDisk, err := os.ReadFile(e.confPath) // newEnv adds its own managed blocks: build on the real file
	if err != nil {
		t.Fatal(err)
	}
	outside := string(onDisk) + "# by hand\n"
	if err := os.WriteFile(e.confPath, []byte(outside), 0o644); err != nil {
		t.Fatal(err)
	}
	d := getDrift(t, e, admin)
	if !d.Detected || d.Added != 1 || d.Removed != 0 || d.KnownID != base.KnownID {
		t.Fatalf("outside edit: %+v", d)
	}

	// Accepting records it and changes nothing on disk.
	if w := e.do(req{method: "POST", path: "/api/squid/drift/accept", cookie: admin, body: map[string]any{}}); w.Code != http.StatusOK {
		t.Fatalf("accept: %d %s", w.Code, w.Body)
	}
	if getDrift(t, e, admin).Detected {
		t.Error("still drifted after accept")
	}
	if got, _ := os.ReadFile(e.confPath); string(got) != outside {
		t.Error("accept must not change the file")
	}

	// A second outside edit, this time reverted through the normal restore.
	if err := os.WriteFile(e.confPath, []byte(outside+"# again\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d = getDrift(t, e, admin)
	if !d.Detected {
		t.Fatal("second edit not detected")
	}
	w := e.do(req{method: "POST", path: "/api/squid/history/" + itoa(d.KnownID) + "/restore", cookie: admin, body: map[string]any{}})
	if w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if got, _ := os.ReadFile(e.confPath); string(got) != outside {
		t.Errorf("revert should bring back the known version:\n%s", got)
	}
	if getDrift(t, e, admin).Detected {
		t.Error("still drifted after the revert")
	}

	// The reverted edit stayed in the history.
	w = e.do(req{method: "GET", path: "/api/squid/history", cookie: admin})
	if !strings.Contains(w.Body.String(), "changed outside the panel") {
		t.Errorf("history should show the outside change: %s", w.Body)
	}
}

func TestAcceptWithoutHistoryIsRefused(t *testing.T) {
	e := newEnv(t)
	admin := e.user("adam", auth.RoleAdmin)
	if w := e.do(req{method: "POST", path: "/api/squid/drift/accept", cookie: admin, body: map[string]any{}}); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("no history: %d, want 422", w.Code)
	}
	if d := getDrift(t, e, admin); d.Detected {
		t.Errorf("no history means nothing to compare: %+v", d)
	}
}
