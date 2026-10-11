package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"squidadmin/backend/internal/auth"
)

func TestTwoFactorFlowThroughTheAPI(t *testing.T) {
	e := newEnv(t)
	adam := e.user("adam", auth.RoleAdmin)

	// Enroll.
	w := e.do(req{method: "POST", path: "/api/auth/2fa/setup", cookie: adam})
	var setup struct{ Secret, URI, QR string }
	json.Unmarshal(w.Body.Bytes(), &setup)
	if w.Code != 200 || len(setup.Secret) != 32 || !strings.HasPrefix(setup.QR, "data:image/png;base64,") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("setup: %d %s", w.Code, w.Body)
	}
	if w := e.do(req{method: "POST", path: "/api/auth/2fa/enable", cookie: adam, body: map[string]string{"code": "000000"}}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a wrong code is 422 (not 401, which would sign the user out): %d", w.Code)
	}
	w = e.do(req{method: "POST", path: "/api/auth/2fa/enable", cookie: adam, body: map[string]string{"code": auth.TOTPCodeNow(setup.Secret)}})
	var enabled struct {
		Codes []string `json:"recovery_codes"`
	}
	json.Unmarshal(w.Body.Bytes(), &enabled)
	if w.Code != 200 || len(enabled.Codes) != 10 {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}

	// A password alone gives no cookie, only a challenge.
	w = e.do(req{method: "POST", path: "/api/auth/login", body: map[string]string{"username": "adam", "password": pw}})
	var first struct {
		Required  bool   `json:"two_factor_required"`
		Challenge string `json:"challenge"`
	}
	json.Unmarshal(w.Body.Bytes(), &first)
	if w.Code != 200 || !first.Required || first.Challenge == "" || strings.Contains(w.Header().Get("Set-Cookie"), "squidadmin_session=") &&
		!strings.Contains(w.Header().Get("Set-Cookie"), "squidadmin_session=;") {
		t.Fatalf("login: %d %s %v", w.Code, w.Body, w.Header())
	}
	if w := e.do(req{method: "POST", path: "/api/auth/login/2fa", body: map[string]string{"challenge": first.Challenge, "code": "999999"}}); w.Code != http.StatusUnauthorized ||
		!strings.Contains(w.Body.String(), "invalid_code") {
		t.Fatalf("wrong code: %d %s", w.Code, w.Body)
	}
	w = e.do(req{method: "POST", path: "/api/auth/login/2fa", body: map[string]string{"challenge": first.Challenge, "code": enabled.Codes[0]}})
	if w.Code != 200 || !strings.Contains(w.Header().Get("Set-Cookie"), "squidadmin_session=") || !strings.Contains(w.Body.String(), `"used_recovery_code":true`) {
		t.Fatalf("recovery code: %d %s", w.Code, w.Body)
	}
	var n int
	e.conn.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'LOGIN 2FA' AND detail LIKE 'signed in with a recovery code (9 left)%'`).Scan(&n)
	if n != 1 {
		t.Error("signing in with a recovery code is audited with how many are left")
	}

	// Require it for administrators: an admin without it can only set it up.
	if w := e.do(req{method: "PUT", path: "/api/panel/security", cookie: adam, body: map[string]bool{"require_admin_2fa": true}}); w.Code != 200 {
		t.Fatalf("require: %d %s", w.Code, w.Body)
	}
	bob := e.user("bob", auth.RoleAdmin)
	if w := e.do(req{method: "GET", path: "/api/squid/status", cookie: bob}); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "two_factor_required") {
		t.Errorf("bob without 2FA: %d %s", w.Code, w.Body)
	}
	if w := e.do(req{method: "GET", path: "/api/auth/me", cookie: bob}); w.Code != 200 || !strings.Contains(w.Body.String(), `"must_enroll_2fa":true`) {
		t.Errorf("me: %d %s", w.Code, w.Body)
	}
	if w := e.do(req{method: "POST", path: "/api/auth/2fa/setup", cookie: bob}); w.Code != 200 {
		t.Errorf("setup must stay reachable: %d", w.Code)
	}
	vera := e.user("vera", auth.RoleViewer)
	if w := e.do(req{method: "GET", path: "/api/squid/status", cookie: vera}); w.Code != 200 {
		t.Errorf("only administrators are required: %d", w.Code)
	}

	// Lost phone: another admin removes it and signs the user out.
	var bobID int64
	e.conn.QueryRow(`SELECT id FROM users WHERE username = 'bob'`).Scan(&bobID)
	if w := e.do(req{method: "POST", path: "/api/panel/users/" + strconv.FormatInt(bobID, 10) + "/2fa/reset", cookie: adam}); w.Code != 200 {
		t.Errorf("reset: %d %s", w.Code, w.Body)
	}
	if w := e.do(req{method: "GET", path: "/api/auth/me", cookie: bob}); w.Code != http.StatusUnauthorized {
		t.Errorf("bob's session must end: %d", w.Code)
	}
	var adamID int64
	e.conn.QueryRow(`SELECT id FROM users WHERE username = 'adam'`).Scan(&adamID)
	if w := e.do(req{method: "POST", path: "/api/panel/users/" + strconv.FormatInt(adamID, 10) + "/2fa/reset", cookie: adam}); w.Code != http.StatusConflict {
		t.Errorf("own reset goes through the account page: %d", w.Code)
	}
	if w := e.do(req{method: "PUT", path: "/api/panel/security", cookie: vera, body: map[string]bool{"require_admin_2fa": false}}); w.Code != http.StatusForbidden {
		t.Errorf("viewer: %d", w.Code)
	}
}
