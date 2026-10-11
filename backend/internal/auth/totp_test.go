package auth

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238, appendix B (SHA-1, 8 digits; the last 6 digits are the 6-digit code).
func TestTOTPMatchesTheRFCVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for unix, want8 := range map[int64]string{
		59:          "94287082",
		1111111109:  "07081804",
		1111111111:  "14050471",
		1234567890:  "89005924",
		2000000000:  "69279037",
		20000000000: "65353130",
	} {
		if got := totpCode(key, unix/30); got != want8[2:] {
			t.Errorf("t=%d: %s, want %s", unix, got, want8[2:])
		}
	}
}

func TestVerifyTOTP(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	now := time.Unix(1111111111, 0)
	step := now.Unix() / 30
	code := totpCode([]byte("12345678901234567890"), step)

	if s, ok := verifyTOTP(secret, code, now, 0); !ok || s != step {
		t.Fatal("the current code must pass")
	}
	if _, ok := verifyTOTP(secret, code[:3]+" "+code[3:], now, 0); !ok {
		t.Error("spaces as typed are fine")
	}
	if _, ok := verifyTOTP(strings.ToLower(secret), code, now, 0); !ok {
		t.Error("a lower-case secret is fine")
	}
	if _, ok := verifyTOTP(secret, code, now.Add(30*time.Second), 0); !ok {
		t.Error("the previous period's code is still accepted (slow typing)")
	}
	if _, ok := verifyTOTP(secret, code, now.Add(90*time.Second), 0); ok {
		t.Error("a code three periods old must fail")
	}
	if _, ok := verifyTOTP(secret, code, now, step); ok {
		t.Error("a code that was already used must fail (replay)")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := verifyTOTP(secret, bad, now, 0); ok {
			t.Errorf("%q must fail", bad)
		}
	}
	if _, ok := verifyTOTP("not base32!", code, now, 0); ok {
		t.Error("a broken secret never verifies")
	}
}

func TestTOTPURI(t *testing.T) {
	u := totpURI("Squid Admin", "admin", "ABC")
	if !strings.HasPrefix(u, "otpauth://totp/Squid%20Admin:admin?") || !strings.Contains(u, "secret=ABC") || !strings.Contains(u, "issuer=Squid+Admin") {
		t.Errorf("uri: %s", u)
	}
	s, _ := newTOTPSecret()
	if len(s) != 32 {
		t.Errorf("160-bit secret in base32 is 32 characters: %q", s)
	}
}
