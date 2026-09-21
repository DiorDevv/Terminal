package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"squidadmin/backend/internal/auth"
)

func TestSystemCheckIsAdminOnlyAndReturnsAReport(t *testing.T) {
	e := newEnv(t)
	viewer := e.user("vera", auth.RoleViewer)
	operator := e.user("olga", auth.RoleOperator)
	admin := e.user("adam", auth.RoleAdmin)

	if w := e.do(req{method: "GET", path: "/api/system/check"}); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", w.Code)
	}
	for name, cookie := range map[string]string{"viewer": viewer, "operator": operator} {
		if w := e.do(req{method: "GET", path: "/api/system/check", cookie: cookie}); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403 (the report names host paths and privileges)", name, w.Code)
		}
	}

	w := e.do(req{method: "GET", path: "/api/system/check", cookie: admin})
	if w.Code != http.StatusOK {
		t.Fatalf("admin: %d %s", w.Code, w.Body)
	}
	var r struct {
		Status  string                             `json:"status"`
		Summary struct{ OK, Warn, Fail, Skip int } `json:"summary"`
		Checks  []struct {
			ID, Group, Status, Detail string
		} `json:"checks"`
		GeneratedAt int64 `json:"generated_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(r.Checks) < 15 || r.GeneratedAt == 0 || r.Status == "" {
		t.Fatalf("report looks empty: %+v", r)
	}
	if r.Summary.OK+r.Summary.Warn+r.Summary.Fail+r.Summary.Skip != len(r.Checks) {
		t.Errorf("summary does not add up: %+v for %d checks", r.Summary, len(r.Checks))
	}
	byID := map[string]string{}
	for _, c := range r.Checks {
		byID[c.ID] = c.Status
		if c.Group == "" || c.Status == "" {
			t.Errorf("incomplete check: %+v", c)
		}
	}
	// The test environment has a fake squid ("true") and a real config file.
	if byID["squid_binary"] != "fail" {
		// "true -v" prints nothing, so no version can be read: the check must say so.
		t.Errorf("squid_binary = %q, want fail for a binary that reports no version", byID["squid_binary"])
	}
	if byID["config_blocks"] != "ok" || byID["config_parses"] != "ok" {
		t.Errorf("the test config should be sound: %v", byID)
	}
}

func TestRawConfigEditorRefusesAStaleSave(t *testing.T) {
	e := newEnv(t)
	admin := e.user("adam", auth.RoleAdmin)

	load := func() (content, revision string) {
		w := e.do(req{method: "GET", path: "/api/squid/config", cookie: admin})
		if w.Code != http.StatusOK {
			t.Fatalf("GET config: %d %s", w.Code, w.Body)
		}
		var r struct{ Content, Revision string }
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || r.Revision == "" {
			t.Fatalf("GET must return a revision: %s", w.Body)
		}
		return r.Content, r.Revision
	}
	save := func(content, revision string) *httptest.ResponseRecorder {
		body := map[string]any{"content": content}
		if revision != "" {
			body["revision"] = revision
		}
		return e.do(req{method: "PUT", path: "/api/squid/config", cookie: admin, body: body})
	}

	// Two editors open the file at once.
	base, rev := load()

	a := save(base+"# admin A\n", rev)
	if a.Code != http.StatusOK {
		t.Fatalf("first save: %d %s", a.Code, a.Body)
	}
	var saved struct{ Revision string }
	json.Unmarshal(a.Body.Bytes(), &saved)
	if saved.Revision == "" || saved.Revision == rev {
		t.Errorf("the save must return the new revision: %s", a.Body)
	}

	// B saves from the stale copy: refused, nothing written.
	b := save(base+"# admin B\n", rev)
	if b.Code != http.StatusConflict {
		t.Fatalf("stale save: %d %s, want 409", b.Code, b.Body)
	}
	if !strings.Contains(b.Body.String(), `"code":"conflict"`) {
		t.Errorf("the client needs the machine-readable code: %s", b.Body)
	}
	if got, _ := os.ReadFile(e.confPath); !strings.Contains(string(got), "# admin A") || strings.Contains(string(got), "# admin B") {
		t.Errorf("A's work must survive:\n%s", got)
	}

	// After reloading, B can save; the revision from the last save works too.
	cur, rev2 := load()
	if rev2 != saved.Revision {
		t.Errorf("the revision returned by save should equal a fresh load's: %s vs %s", saved.Revision, rev2)
	}
	if w := save(cur+"# admin B\n", rev2); w.Code != http.StatusOK {
		t.Errorf("save after reloading: %d %s", w.Code, w.Body)
	}

	// Scripts without a revision keep the old unconditional behaviour.
	if w := save(cur+"# script\n", ""); w.Code != http.StatusOK {
		t.Errorf("save without a revision: %d %s", w.Code, w.Body)
	}
}
