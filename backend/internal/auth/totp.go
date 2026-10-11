package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Time-based one-time passwords (RFC 6238): the six-digit codes of Google
// Authenticator, Microsoft Authenticator, FreeOTP and the like. SHA-1, 30
// seconds, 6 digits: the defaults every app understands.

const (
	totpPeriod = 30
	totpDigits = 6
	// totpSkew accepts the code of the previous and the next period, for a
	// phone whose clock is a little off and a user who types slowly.
	totpSkew = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// newTOTPSecret returns a random 160-bit secret in base32.
func newTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b32.EncodeToString(b), nil
}

// totpURI is what the QR code holds: the app reads issuer, account and secret.
func totpURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func totpCode(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// normalizeCode accepts "123 456" or "123-456" as typed.
func normalizeCode(code string) string {
	return strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code))
}

// verifyTOTP checks a code against the secret at time now. lastStep is the
// newest step a code was already accepted for: a code is single-use, so one
// seen over someone's shoulder cannot be replayed. It returns the step that
// matched.
func verifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return 0, false
	}
	code = normalizeCode(code)
	if len(code) != totpDigits {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for s := cur - totpSkew; s <= cur+totpSkew; s++ {
		if s <= lastStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(totpCode(key, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// TOTPCodeNow is the code an authenticator app shows right now for the
// secret (tests and diagnostics).
func TOTPCodeNow(secretB32 string) string {
	key, err := b32.DecodeString(strings.ToUpper(secretB32))
	if err != nil {
		return ""
	}
	return totpCode(key, time.Now().Unix()/totpPeriod)
}
