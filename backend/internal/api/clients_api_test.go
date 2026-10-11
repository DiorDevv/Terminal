package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"squidadmin/backend/internal/auth"
)

func TestClientsPageAndPACFile(t *testing.T) {
	e := newEnv(t)
	viewer := e.user("vera", auth.RoleViewer)
	operator := e.user("olga", auth.RoleOperator)
	admin := e.user("adam", auth.RoleAdmin)

	// The PAC file needs no login: devices fetch it before anyone signs in.
	pac := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/proxy.pac", nil)
		r.RemoteAddr = "10.1.2.77:5000"
		w := httptest.NewRecorder()
		e.router.ServeHTTP(w, r)
		return w
	}
	w := pac()
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/x-ns-proxy-autoconfig" ||
		!strings.Contains(w.Body.String(), `return "PROXY 10.1.2.5:3128";`) {
		t.Fatalf("default PAC: %d %q %s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}

	w = e.do(req{method: "GET", path: "/api/squid/clients", cookie: viewer})
	var got struct {
		Config struct {
			Proxies []string `json:"proxies"`
		} `json:"config"`
		Saved    bool   `json:"saved"`
		PACURL   string `json:"pac_url"`
		Overview struct {
			Networks []struct{ Label, Decision string } `json:"networks"`
			Internet struct{ Decision string }          `json:"internet"`
		} `json:"overview"`
	}
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got.Saved || got.PACURL != "http://example.com/proxy.pac" || len(got.Overview.Networks) != 1 || got.Overview.Internet.Decision == "" {
		t.Fatalf("viewer GET: %d %s", w.Code, w.Body)
	}

	body := map[string]any{"proxies": []string{"proxy1.corp.local:3128", "proxy2.corp.local:3128"}, "bypass_domains": []string{"corp.local"}, "pac_enabled": true}
	if w := e.do(req{method: "PUT", path: "/api/squid/clients", cookie: operator, body: body}); w.Code != http.StatusForbidden {
		t.Errorf("operator PUT: %d, want 403 (it changes every client)", w.Code)
	}
	if w := e.do(req{method: "PUT", path: "/api/squid/clients", cookie: admin, body: map[string]any{"proxies": []string{"no port"}}}); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid: %d", w.Code)
	}
	if w := e.do(req{method: "PUT", path: "/api/squid/clients", cookie: admin, body: body}); w.Code != 200 {
		t.Fatalf("admin PUT: %d %s", w.Code, w.Body)
	}
	if w := pac(); !strings.Contains(w.Body.String(), `return "PROXY proxy1.corp.local:3128; PROXY proxy2.corp.local:3128";`) {
		t.Errorf("saved PAC: %s", w.Body)
	}

	body["pac_enabled"] = false
	e.do(req{method: "PUT", path: "/api/squid/clients", cookie: admin, body: body})
	if w := pac(); w.Code != http.StatusNotFound {
		t.Errorf("switched off: %d", w.Code)
	}
}
