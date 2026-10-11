package api

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"squidadmin/backend/internal/auth"
)

func decode(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatalf("not JSON (%d): %s", w.Code, w.Body)
	}
}

func TestBackupsAreAdminOnly(t *testing.T) {
	e := newEnv(t)
	operator := e.user("olga", auth.RoleOperator)
	for _, r := range []req{
		{method: "GET", path: "/api/system/backups"},
		{method: "POST", path: "/api/system/backups"},
		{method: "POST", path: "/api/system/backups/x/download"},
		{method: "POST", path: "/api/system/backups/x/restore"},
		{method: "POST", path: "/api/system/restore"},
	} {
		r.cookie = operator
		if w := e.do(r); w.Code != http.StatusForbidden {
			t.Errorf("operator %s %s: %d, want 403 (a backup holds password hashes and secrets)", r.method, r.path, w.Code)
		}
	}
}

func TestBackupCreateListDownloadRestore(t *testing.T) {
	e := newEnv(t)
	admin := e.user("adam", auth.RoleAdmin)

	w := e.do(req{method: "POST", path: "/api/system/backups", cookie: admin})
	var created struct{ Backup struct{ Name, Kind string } }
	decode(t, w, &created)
	if w.Code != 200 || created.Backup.Kind != "manual" {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	name := created.Backup.Name

	w = e.do(req{method: "GET", path: "/api/system/backups", cookie: admin})
	var list struct {
		Backups   []struct{ Name string }
		AutoHours int `json:"auto_hours"`
	}
	decode(t, w, &list)
	if len(list.Backups) != 1 || list.Backups[0].Name != name || list.AutoHours != 24 {
		t.Fatalf("list: %s", w.Body)
	}

	w = e.do(req{method: "POST", path: "/api/system/backups/" + name + "/download", cookie: admin})
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), name) || w.Body.Len() < 100 ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("download: %d %v", w.Code, w.Header())
	}
	archive := w.Body.Bytes()

	// Change something, then restore the uploaded file.
	os.WriteFile(e.passwd, []byte("mallory:x\n"), 0o644)
	w = e.upload(admin, "/api/system/restore/preview", archive, "")
	var p struct {
		Current, Backup struct {
			ProxyUsers int `json:"proxy_users"`
		}
		Problems []string
	}
	decode(t, w, &p)
	if w.Code != 200 || p.Current.ProxyUsers != 1 || p.Backup.ProxyUsers != 2 || len(p.Problems) != 0 {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	w = e.upload(admin, "/api/system/restore", archive, `{"stats": true}`)
	var res struct {
		SafetyBackup string `json:"safety_backup"`
		SignedOut    bool   `json:"signed_out"`
	}
	decode(t, w, &res)
	if w.Code != 200 || !strings.HasSuffix(res.SafetyBackup, "-pre-restore.tar.gz") || res.SignedOut {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if got, _ := os.ReadFile(e.passwd); string(got) != "alice:fake-hash\nbob:fake-hash\n" {
		t.Errorf("passwd not restored: %q", got)
	}

	// The stored safety backup restores by name, and the session survives
	// (panel accounts were not restored).
	w = e.do(req{method: "POST", path: "/api/system/backups/" + res.SafetyBackup + "/restore", cookie: admin, body: map[string]bool{}})
	if w.Code != 200 {
		t.Fatalf("restore stored: %d %s", w.Code, w.Body)
	}
	if got, _ := os.ReadFile(e.passwd); string(got) != "mallory:x\n" {
		t.Errorf("undo: %q", got)
	}

	// Every one of these is in the audit log, with the backup's name.
	var n int
	e.conn.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action LIKE 'POST /system/%' AND status = 200`).Scan(&n)
	if n != 5 {
		t.Errorf("audited %d backup actions, want 5", n)
	}

	w = e.do(req{method: "DELETE", path: "/api/system/backups/" + name, cookie: admin})
	if w.Code != 200 {
		t.Fatalf("delete: %d", w.Code)
	}
}

func TestBackupRejectsBadInput(t *testing.T) {
	e := newEnv(t)
	admin := e.user("adam", auth.RoleAdmin)
	for _, path := range []string{
		"/api/system/backups/..%2Fapi.db/download",
		"/api/system/backups/api.db/download",
		"/api/system/backups/nope/preview",
	} {
		if w := e.do(req{method: "POST", path: path, cookie: admin}); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, w.Code)
		}
	}
	if w := e.do(req{method: "DELETE", path: "/api/system/backups/..%2Fapi.db", cookie: admin}); w.Code != http.StatusNotFound {
		t.Errorf("delete outside: %d", w.Code)
	}
	if w := e.upload(admin, "/api/system/restore/preview", []byte("not a backup"), ""); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("garbage: %d %s", w.Code, w.Body)
	}
	if w := e.do(req{method: "POST", path: "/api/system/restore", cookie: admin}); w.Code != http.StatusBadRequest {
		t.Errorf("no file: %d", w.Code)
	}
}

// The upload limit is raised only for the restore routes.
func TestRestoreUploadMayExceedTheNormalBodyLimit(t *testing.T) {
	e := newEnv(t)
	admin := e.user("adam", auth.RoleAdmin)
	big := bytes.Repeat([]byte("x"), MaxBodyBytes+1024)
	if w := e.upload(admin, "/api/system/restore/preview", big, ""); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("a large upload must be read (and then refused as not a backup): %d %s", w.Code, w.Body)
	}
	if w := e.upload(admin, "/api/squid/proxy-users-import", big, ""); w.Code == http.StatusOK {
		t.Error("other routes keep the normal limit")
	}
}

func (e *env) upload(cookie, path string, data []byte, options string) *httptest.ResponseRecorder {
	e.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "backup.tar.gz")
	fw.Write(data)
	if options != "" {
		mw.WriteField("options", options)
	}
	mw.Close()
	hr := httptest.NewRequest("POST", path, &body)
	hr.Header.Set("Content-Type", mw.FormDataContentType())
	hr.Header.Set(CSRFHeader, CSRFValue)
	hr.AddCookie(&http.Cookie{Name: "squidadmin_session", Value: cookie})
	hr.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, hr)
	return w
}
