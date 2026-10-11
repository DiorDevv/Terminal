// Package secret encrypts the secrets the panel keeps in its database (the
// two-factor keys of panel accounts, the alert channels' tokens and passwords)
// with a key kept in a separate file.
//
// The database alone, copied off the server or sent along with a bug report,
// then gives away none of them. The key file sits next to it, readable by the
// panel's user only; the protection is against the database travelling
// without the key, not against someone who can read both.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// prefix marks a sealed value, so plain values written by earlier versions are
// recognised and can be sealed on the way.
const prefix = "enc:v1:"

// KeySize is the size of the key file in bytes (AES-256).
const KeySize = 32

var ErrNotSealed = errors.New("value is not sealed")

// Box seals and opens values with one key.
type Box struct {
	aead cipher.AEAD
	key  []byte
}

// New makes a Box from a 32-byte key.
func New(key []byte) (*Box, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes, is %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead, key: append([]byte(nil), key...)}, nil
}

// LoadOrCreate reads the key file, creating it (0600) with a random key when
// it does not exist yet.
func LoadOrCreate(path string) (*Box, error) {
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, KeySize)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		// O_EXCL: two panels starting at once must not each write a key.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return LoadOrCreate(path)
		}
		if err != nil {
			return nil, fmt.Errorf("create key file: %w", err)
		}
		if _, err := f.Write(key); err != nil {
			f.Close()
			os.Remove(path)
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		return New(key)
	}
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(path, 0o600)
	}
	return New(key)
}

// Key returns the raw key (for backups).
func (b *Box) Key() []byte { return append([]byte(nil), b.key...) }

// IsSealed reports whether v was produced by Seal.
func IsSealed(v string) bool { return strings.HasPrefix(v, prefix) }

// Seal encrypts v. The empty string stays empty (no secret is no secret).
func (b *Box) Seal(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b.aead.Seal(nonce, nonce, []byte(v), []byte(prefix))
	return prefix + base64.RawStdEncoding.EncodeToString(out), nil
}

// Open decrypts a sealed value. The empty string opens to itself.
func (b *Box) Open(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	if !IsSealed(v) {
		return "", ErrNotSealed
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(v, prefix))
	if err != nil {
		return "", fmt.Errorf("sealed value is damaged: %w", err)
	}
	n := b.aead.NonceSize()
	if len(raw) < n {
		return "", errors.New("sealed value is damaged")
	}
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], []byte(prefix))
	if err != nil {
		return "", errors.New("sealed value cannot be opened with this key (was the key file replaced?)")
	}
	return string(plain), nil
}

// OpenOrPlain opens a sealed value and passes a plain one (written by an
// earlier version) through unchanged.
func (b *Box) OpenOrPlain(v string) (string, error) {
	if !IsSealed(v) {
		return v, nil
	}
	return b.Open(v)
}

// Reseal opens v with from and seals it with to: moving a value written on
// another server (a restored backup) to this server's key.
func Reseal(v string, from, to *Box) (string, error) {
	plain, err := from.OpenOrPlain(v)
	if err != nil {
		return "", err
	}
	return to.Seal(plain)
}
