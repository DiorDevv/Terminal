package tlsserve

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSelfSignedIsMadeOnceKeptAndRenewedBeforeItExpires(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)

	c1, info1, err := SelfSigned(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"cert.pem", "key.pem"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v, want 0600", f, err, fi)
		}
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode().Perm())
	}
	leaf := c1.Leaf
	host, _ := os.Hostname()
	if err := leaf.VerifyHostname(host); err != nil {
		t.Errorf("must cover the host name: %v", err)
	}
	for _, name := range []string{"localhost", "127.0.0.1"} {
		if err := leaf.VerifyHostname(name); err != nil {
			t.Errorf("must cover %s: %v", name, err)
		}
	}
	if len(info1.Fingerprint) != 32*3-1 || info1.Mode != ModeSelfSigned {
		t.Errorf("info: %+v", info1)
	}

	// The next start uses the same certificate (browsers remember the exception).
	_, info2, err := SelfSigned(dir, now.Add(24*time.Hour))
	if err != nil || info2.Fingerprint != info1.Fingerprint {
		t.Fatalf("must be kept: %v %s vs %s", err, info2.Fingerprint, info1.Fingerprint)
	}

	// Close to expiry it is replaced.
	_, info3, err := SelfSigned(dir, leaf.NotAfter.Add(-29*24*time.Hour))
	if err != nil || info3.Fingerprint == info1.Fingerprint {
		t.Fatalf("must be renewed: %v", err)
	}

	// A damaged file is replaced too, rather than stopping the panel.
	os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("garbage"), 0o600)
	if _, _, err := SelfSigned(dir, now); err != nil {
		t.Fatalf("damaged: %v", err)
	}
}

func writePair(t *testing.T, dir string, now time.Time) (string, string) {
	t.Helper()
	certPEM, keyPEM, err := generate(now)
	if err != nil {
		t.Fatal(err)
	}
	cp, kp := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(cp, certPEM, 0o644)
	os.WriteFile(kp, keyPEM, 0o600)
	return cp, kp
}

func TestFilesAreReloadedWhenReplaced(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	cp, kp := writePair(t, dir, now)
	f, info, err := LoadFiles(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	clock := now
	f.now = func() time.Time { return clock }

	// A renewal: new pair, same paths.
	writePair(t, dir, now)
	later := now.Add(time.Minute)
	os.Chtimes(cp, later, later)
	os.Chtimes(kp, later, later)

	got, _ := f.GetCertificate(nil)
	if describe(ModeFiles, got.Leaf).Fingerprint != info.Fingerprint {
		t.Error("files are not looked at more than every 10 seconds")
	}
	clock = clock.Add(11 * time.Second)
	got, _ = f.GetCertificate(nil)
	if describe(ModeFiles, got.Leaf).Fingerprint == info.Fingerprint || f.Current().Fingerprint == info.Fingerprint {
		t.Error("a replaced pair must be picked up")
	}

	// A broken replacement keeps the working one.
	good := f.Current().Fingerprint
	os.WriteFile(cp, []byte("half-written"), 0o644)
	os.Chtimes(cp, later.Add(time.Hour), later.Add(time.Hour))
	clock = clock.Add(11 * time.Second)
	if got, err := f.GetCertificate(nil); err != nil || describe(ModeFiles, got.Leaf).Fingerprint != good {
		t.Error("a broken pair must not replace the working one")
	}
}

func TestLoadFilesFailsLoudly(t *testing.T) {
	if _, _, err := LoadFiles("/nope/c.pem", "/nope/k.pem"); err == nil || !strings.Contains(err.Error(), "/nope/c.pem") {
		t.Fatalf("got %v", err)
	}
}

// One port: a TLS client gets the panel, a plain HTTP client a redirect to it.
func TestOnePortServesHTTPSAndRedirectsHTTP(t *testing.T) {
	cert, _, err := SelfSigned(filepath.Join(t.TempDir(), "tls"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsL, plainL := Split(l, Config(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }))
	app := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("the panel must see the request as TLS (Secure cookies depend on it)")
		}
		io.WriteString(w, "panel")
	})}
	redirect := &http.Server{Handler: Redirect()}
	go app.Serve(tlsL)
	go redirect.Serve(plainL)
	defer app.Close()
	defer redirect.Close()
	addr := l.Addr().String()

	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	res, err := client.Get("https://" + addr + "/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "panel" {
		t.Errorf("https: %q", body)
	}

	res, err = client.Get("http://" + addr + "/history?x=1")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusPermanentRedirect || res.Header.Get("Location") != "https://"+addr+"/history?x=1" {
		t.Errorf("http: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// TLS 1.1 is refused.
	if c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11}); err == nil {
		c.Close()
		t.Error("TLS below 1.2 must be refused")
	}

	// A connection that never says anything does not block others.
	idle, _ := net.Dial("tcp", addr)
	defer idle.Close()
	if res, err := client.Get("https://" + addr + "/"); err != nil {
		t.Fatalf("blocked by an idle connection: %v", err)
	} else {
		res.Body.Close()
	}

	// Closing stops both.
	tlsL.Close()
	if _, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		// The port may still accept briefly on some systems; Accept must fail.
		if _, err := tlsL.Accept(); err == nil {
			t.Error("Accept after Close")
		}
	}
}

func TestRedirectRefusesStrangeHosts(t *testing.T) {
	for _, host := range []string{"", "evil.example/path"} {
		r, _ := http.NewRequest("GET", "http://x/", nil)
		r.Host = host
		w := &recorder{h: http.Header{}}
		Redirect().ServeHTTP(w, r)
		if w.code != http.StatusBadRequest {
			t.Errorf("host %q: %d", host, w.code)
		}
	}
}

type recorder struct {
	h    http.Header
	code int
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(c int)           { r.code = c }

func TestOwnRenewsWhileRunning(t *testing.T) {
	o, err := NewOwn(filepath.Join(t.TempDir(), "tls"))
	if err != nil {
		t.Fatal(err)
	}
	first := o.Current()
	if c, _ := o.GetCertificate(nil); describe(ModeSelfSigned, c.Leaf).Fingerprint != first.Fingerprint {
		t.Fatal("same certificate while it is fresh")
	}
	o.now = func() time.Time { return first.NotAfter.Add(-time.Hour) }
	c, _ := o.GetCertificate(nil)
	if describe(ModeSelfSigned, c.Leaf).Fingerprint == first.Fingerprint || o.Current().NotAfter.Before(first.NotAfter) {
		t.Error("a certificate about to expire must be replaced on the next connection")
	}
}

var _ Source = (*Own)(nil)
var _ Source = (*Files)(nil)
