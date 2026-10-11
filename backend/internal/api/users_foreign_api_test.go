package api

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"squidadmin/backend/internal/auth"
)

// On a company proxy that logs people in through AD, adding a panel proxy
// account would add a basic login next to it and make every browser ask for a
// password. The panel refuses and leaves the files alone.
func TestProxyAccountsAreRefusedNextToAnotherLogin(t *testing.T) {
	e := newEnv(t)
	admin := e.user("adam", auth.RoleAdmin)
	conf, _ := os.ReadFile(e.confPath)
	os.WriteFile(e.confPath, []byte("auth_param negotiate program /usr/lib/squid/negotiate_kerberos_auth\n"+string(conf)), 0o644)
	passwd, _ := os.ReadFile(e.passwd)

	w := e.do(req{method: "POST", path: "/api/squid/users", cookie: admin, body: map[string]string{"username": "newbie", "password": "Secret-pass-1"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "foreign_auth") || !strings.Contains(w.Body.String(), "negotiate") {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if got, _ := os.ReadFile(e.passwd); string(got) != string(passwd) {
		t.Error("passwd must not change")
	}
	if got, _ := os.ReadFile(e.confPath); strings.Count(string(got), "auth_param basic program") != strings.Count(string(conf), "auth_param basic program") {
		t.Error("no basic login may be added")
	}
}
