// Package tlsserve lets the panel speak HTTPS by itself, without a reverse
// proxy in front of it.
//
// Two sources of certificates: a self-signed one that the panel makes and
// keeps in its data directory (renewed before it expires), or certificate and
// key files given by the administrator (re-read when they are replaced, so a
// renewal needs no restart). Both are served on the panel's one port: a
// browser that still asks for http:// is sent to https:// instead of getting a
// garbled answer.
package tlsserve

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Modes for TLS_MODE.
const (
	ModeOff        = "off"
	ModeSelfSigned = "self-signed"
	ModeFiles      = "files"
)

// selfSignedLife is how long a generated certificate is valid; it is renewed
// once less than renewBefore is left.
const (
	selfSignedLife = 3 * 365 * 24 * time.Hour
	renewBefore    = 30 * 24 * time.Hour
)

// Info describes the certificate in use, for the log and the system check.
type Info struct {
	Mode        string    `json:"mode"`
	Subject     string    `json:"subject"`
	Names       []string  `json:"names"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"` // SHA-256, colon-separated hex
}

func describe(mode string, leaf *x509.Certificate) Info {
	sum := sha256.Sum256(leaf.Raw)
	hexParts := make([]string, len(sum))
	for i, b := range sum {
		hexParts[i] = fmt.Sprintf("%02X", b)
	}
	names := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return Info{Mode: mode, Subject: leaf.Subject.CommonName, Names: names, NotAfter: leaf.NotAfter,
		Fingerprint: strings.Join(hexParts, ":")}
}

// ------------------------------------------------------------- self-signed

// SelfSigned loads the panel's own certificate from dir, making a new one
// when there is none, it cannot be read, or it expires within 30 days.
func SelfSigned(dir string, now time.Time) (tls.Certificate, Info, error) {
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil && c.Leaf != nil && c.Leaf.NotAfter.Sub(now) > renewBefore {
		return c, describe(ModeSelfSigned, c.Leaf), nil
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, Info{}, fmt.Errorf("create certificate directory: %w", err)
	}
	certPEM, keyPEM, err := generate(now)
	if err != nil {
		return tls.Certificate{}, Info{}, err
	}
	// Key first: a certificate without its key is useless, the other way round
	// a later start just makes a new pair.
	if err := writePrivate(keyPath, keyPEM); err != nil {
		return tls.Certificate{}, Info{}, err
	}
	if err := writePrivate(certPath, certPEM); err != nil {
		return tls.Certificate{}, Info{}, err
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, Info{}, err
	}
	return c, describe(ModeSelfSigned, c.Leaf), nil
}

// generate makes an ECDSA P-256 certificate for this machine's name and
// addresses, so the browser warning is about trust only, not a name mismatch.
func generate(now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "squidadmin"
	}
	dns, ips := localNames(host)

	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host, Organization: []string{"Squid Admin (self-signed)"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(selfSignedLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

// localNames lists the host name, localhost and every address of this machine.
func localNames(host string) (dns []string, ips []net.IP) {
	dns = []string{host}
	if host != "localhost" {
		dns = append(dns, "localhost")
	}
	seen := map[string]bool{}
	add := func(ip net.IP) {
		if ip == nil || ip.IsLinkLocalUnicast() || seen[ip.String()] {
			return
		}
		seen[ip.String()] = true
		ips = append(ips, ip)
	}
	add(net.IPv4(127, 0, 0, 1))
	add(net.IPv6loopback)
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				add(n.IP)
			}
		}
	}
	return dns, ips
}

func writePrivate(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tls-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Source hands out the certificate to serve and describes it.
type Source interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
	Current() Info
}

// Own is the panel's self-signed certificate, renewed in place when it comes
// within 30 days of expiry (a panel can run for years without a restart).
type Own struct {
	dir string
	mu  sync.Mutex
	c   tls.Certificate
	now func() time.Time
}

func NewOwn(dir string) (*Own, error) {
	o := &Own{dir: dir, now: time.Now}
	c, _, err := SelfSigned(dir, o.now())
	if err != nil {
		return nil, err
	}
	o.c = c
	return o, nil
}

func (o *Own) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if now := o.now(); o.c.Leaf.NotAfter.Sub(now) <= renewBefore {
		if c, _, err := SelfSigned(o.dir, now); err == nil {
			o.c = c
		}
	}
	c := o.c
	return &c, nil
}

func (o *Own) Current() Info {
	o.mu.Lock()
	defer o.mu.Unlock()
	return describe(ModeSelfSigned, o.c.Leaf)
}

// ------------------------------------------------------------------ files

// Files serves the certificate in certPath/keyPath and picks up a replaced
// pair (a renewal) without a restart. A pair that cannot be loaded keeps the
// previous one in use.
type Files struct {
	certPath, keyPath string

	mu      sync.Mutex
	cert    *tls.Certificate
	stamp   string
	checked time.Time
	now     func() time.Time
}

// LoadFiles reads the pair once; it fails when the files are not usable, so a
// mistake shows at start-up rather than at the first browser.
func LoadFiles(certPath, keyPath string) (*Files, Info, error) {
	f := &Files{certPath: certPath, keyPath: keyPath, now: time.Now}
	c, stamp, err := f.load()
	if err != nil {
		return nil, Info{}, err
	}
	f.cert, f.stamp, f.checked = c, stamp, f.now()
	return f, describe(ModeFiles, c.Leaf), nil
}

func (f *Files) stampOf() string {
	var parts []string
	for _, p := range []string{f.certPath, f.keyPath} {
		fi, err := os.Stat(p)
		if err != nil {
			return ""
		}
		parts = append(parts, fmt.Sprintf("%d/%d", fi.Size(), fi.ModTime().UnixNano()))
	}
	return strings.Join(parts, ",")
}

func (f *Files) load() (*tls.Certificate, string, error) {
	stamp := f.stampOf()
	c, err := tls.LoadX509KeyPair(f.certPath, f.keyPath)
	if err != nil {
		return nil, "", fmt.Errorf("load TLS certificate %s / key %s: %w", f.certPath, f.keyPath, err)
	}
	return &c, stamp, nil
}

// GetCertificate is for tls.Config. The files are looked at no more than once
// every 10 seconds.
func (f *Files) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now := f.now(); now.Sub(f.checked) >= 10*time.Second {
		f.checked = now
		if stamp := f.stampOf(); stamp != "" && stamp != f.stamp {
			if c, s, err := f.load(); err == nil {
				f.cert, f.stamp = c, s
			}
		}
	}
	return f.cert, nil
}

// Current describes the certificate in use now.
func (f *Files) Current() Info {
	f.mu.Lock()
	defer f.mu.Unlock()
	return describe(ModeFiles, f.cert.Leaf)
}

// ------------------------------------------------------------- one port

// Config is the TLS configuration the panel serves with.
func Config(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: get,
		// HTTP/1.1 only: the live log is a WebSocket, which needs it.
		NextProtos: []string{"http/1.1"},
	}
}

// Split serves TLS and plain HTTP on one listener. Each new connection is
// sorted by its first byte (a TLS handshake starts with 0x16): TLS connections
// come out of the first listener already wrapped, plain ones out of the
// second, for a server that sends them to https://.
func Split(l net.Listener, conf *tls.Config) (tlsL, plainL net.Listener) {
	s := &splitter{inner: l, conf: conf,
		tlsCh: make(chan net.Conn), plainCh: make(chan net.Conn), done: make(chan struct{})}
	go s.run()
	return &chanListener{s: s, ch: s.tlsCh}, &chanListener{s: s, ch: s.plainCh}
}

type splitter struct {
	inner          net.Listener
	conf           *tls.Config
	tlsCh, plainCh chan net.Conn
	done           chan struct{}
	once           sync.Once
	err            error
}

// peekTimeout bounds how long a connection may stay silent before it is
// sorted; a client that never speaks is dropped.
const peekTimeout = 10 * time.Second

func (s *splitter) run() {
	for {
		c, err := s.inner.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			s.close(err)
			return
		}
		go s.sort(c)
	}
}

func (s *splitter) sort(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(peekTimeout))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	pc := &peekedConn{Conn: c, r: br}

	var out net.Conn = pc
	ch := s.plainCh
	if first[0] == 0x16 {
		out, ch = tls.Server(pc, s.conf), s.tlsCh
	}
	select {
	case ch <- out:
	case <-s.done:
		c.Close()
	}
}

func (s *splitter) close(err error) {
	s.once.Do(func() {
		s.err = err
		close(s.done)
		s.inner.Close()
	})
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) { return p.r.Read(b) }

type chanListener struct {
	s  *splitter
	ch chan net.Conn
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.s.done:
		if l.s.err != nil && !errors.Is(l.s.err, net.ErrClosed) {
			return nil, l.s.err
		}
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.s.close(net.ErrClosed)
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.s.inner.Addr() }

// Redirect answers every plain-HTTP request with a permanent redirect to the
// same address over HTTPS.
func Redirect() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "" || strings.ContainsAny(r.Host, "/\\ ") {
			http.Error(w, "use https://", http.StatusBadRequest)
			return
		}
		w.Header().Set("Connection", "close")
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}
