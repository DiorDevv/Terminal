package api

import (
	"encoding/json"
	"net/http"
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
