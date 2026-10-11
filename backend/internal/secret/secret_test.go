package secret

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := LoadOrCreate(filepath.Join(t.TempDir(), "k", "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	s1, _ := b.Seal("123456:telegram-token")
	s2, _ := b.Seal("123456:telegram-token")
	if !IsSealed(s1) || s1 == s2 || strings.Contains(s1, "telegram") {
		t.Fatalf("sealed values must be opaque and differ each time: %q %q", s1, s2)
	}
	if got, err := b.Open(s1); err != nil || got != "123456:telegram-token" {
		t.Fatalf("open: %q %v", got, err)
	}
	if v, _ := b.Seal(""); v != "" {
		t.Error("empty stays empty")
	}
	if _, err := b.Open("plain"); err != ErrNotSealed {
		t.Errorf("plain value: %v", err)
	}
	if v, err := b.OpenOrPlain("plain"); v != "plain" || err != nil {
		t.Error("values from earlier versions pass through")
	}
	tampered := s1[:len(s1)-2] + "AA"
	if _, err := b.Open(tampered); err == nil {
		t.Error("a changed value must not open")
	}
}

func TestKeyFileIsPrivateAndStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.key")
	a, _ := LoadOrCreate(path)
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 || fi.Size() != KeySize {
		t.Fatalf("key file %v %d", fi.Mode().Perm(), fi.Size())
	}
	sealed, _ := a.Seal("x")
	b, _ := LoadOrCreate(path)
	if v, err := b.Open(sealed); err != nil || v != "x" {
		t.Fatal("the same file must give the same key")
	}
	os.Chmod(path, 0o644)
	LoadOrCreate(path)
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Error("a readable key file is tightened")
	}
}

func TestConcurrentFirstStartMakesOneKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.key")
	var wg sync.WaitGroup
	keys := make([][]byte, 8)
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := LoadOrCreate(path)
			if err == nil {
				keys[i] = b.Key()
			}
		}()
	}
	wg.Wait()
	for _, k := range keys[1:] {
		if !bytes.Equal(k, keys[0]) {
			t.Fatal("every start must end up with the same key")
		}
	}
}

func TestResealMovesToAnotherKey(t *testing.T) {
	from, _ := LoadOrCreate(filepath.Join(t.TempDir(), "a"))
	to, _ := LoadOrCreate(filepath.Join(t.TempDir(), "b"))
	s, _ := from.Seal("pw")
	r, err := Reseal(s, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := from.Open(r); err == nil {
		t.Error("the old key must no longer open it")
	}
	if v, _ := to.Open(r); v != "pw" {
		t.Error("the new key opens it")
	}
	if r, _ := Reseal("plain", from, to); !IsSealed(r) {
		t.Error("a plain value gets sealed")
	}
	if _, err := New([]byte("short")); err == nil {
		t.Error("wrong key size")
	}
}
