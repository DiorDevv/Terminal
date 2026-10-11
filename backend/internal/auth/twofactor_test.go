package auth

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"squidadmin/backend/internal/secret"
)

// tfRig is an admin ("boss") with a clock the test moves.
type tfRig struct {
	t     *testing.T
	svc   *Service
	clock time.Time
	id    int64
}

func newTF(t *testing.T) *tfRig {
	t.Helper()
	svc := newSvcWithAdmin(t)
	box, err := secret.LoadOrCreate(filepath.Join(t.TempDir(), "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetBox(box)
	r := &tfRig{t: t, svc: svc, clock: time.Unix(1_800_000_000, 0)}
	svc.now = func() time.Time { return r.clock }
	_, u, err := svc.Login("boss", goodPass, "10.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	r.id = u.ID
	return r
}

func (r *tfRig) code(secretB32 string) string {
	key, _ := b32.DecodeString(secretB32)
	return totpCode(key, r.clock.Unix()/totpPeriod)
}

func (r *tfRig) next() { r.clock = r.clock.Add(totpPeriod * time.Second) }

// enroll turns two-factor login on and returns the secret and recovery codes.
func (r *tfRig) enroll() (string, []string) {
	r.t.Helper()
	s, uri, err := r.svc.BeginTwoFactor(r.id)
	if err != nil || !strings.Contains(uri, "secret="+s) {
		r.t.Fatalf("begin: %v %s", err, uri)
	}
	codes, err := r.svc.EnableTwoFactor(r.id, r.code(s))
	if err != nil {
		r.t.Fatalf("enable: %v", err)
	}
	r.next()
	return s, codes
}

func (r *tfRig) challenge() string {
	r.t.Helper()
	tok, _, err := r.svc.Login("boss", goodPass, "10.0.0.1", "ua")
	var sf *SecondFactorRequired
	if tok != "" || !errors.As(err, &sf) || sf.Challenge == "" {
		r.t.Fatalf("a password alone must not open a session: tok=%q err=%v", tok, err)
	}
	return sf.Challenge
}

func TestEnrollmentNeedsAWorkingCodeAndKeepsTheSecretSealed(t *testing.T) {
	r := newTF(t)
	s, _, _ := r.svc.BeginTwoFactor(r.id)
	var stored string
	r.svc.db.QueryRow(`SELECT totp_secret FROM users WHERE id = ?`, r.id).Scan(&stored)
	if !secret.IsSealed(stored) || strings.Contains(stored, s) {
		t.Fatalf("the secret must be stored sealed: %q", stored)
	}
	if _, err := r.svc.EnableTwoFactor(r.id, "000000"); !errors.Is(err, ErrCodeInvalid) {
		t.Fatalf("wrong first code: %v", err)
	}
	if u, _ := r.svc.getUser(r.id); u.TwoFactor {
		t.Fatal("not on before a right code")
	}
	// Until it is on, the password alone still signs in (half-done setup).
	if tok, _, err := r.svc.Login("boss", goodPass, "", ""); err != nil || tok == "" {
		t.Fatal("an unfinished setup must not lock the user out")
	}
	codes, err := r.svc.EnableTwoFactor(r.id, r.code(s))
	if err != nil || len(codes) != 10 || len(codes[0]) != 9 || codes[0][4] != '-' {
		t.Fatalf("enable: %v %v", codes, err)
	}
	if r.svc.RecoveryCodesLeft(r.id) != 10 {
		t.Error("10 recovery codes")
	}
	if _, _, err := r.svc.BeginTwoFactor(r.id); !errors.Is(err, ErrTwoFactorEnabled) {
		t.Error("cannot re-enroll over an active second factor")
	}
}

func TestLoginWithCode(t *testing.T) {
	r := newTF(t)
	s, _ := r.enroll()

	ch := r.challenge()
	if _, _, _, err := r.svc.LoginSecondFactor(ch, "000000", "10.0.0.1", "ua"); !errors.Is(err, ErrCodeInvalid) {
		t.Fatalf("wrong code: %v", err)
	}
	tok, u, rec, err := r.svc.LoginSecondFactor(ch, r.code(s), "10.0.0.1", "ua")
	if err != nil || tok == "" || !u.TwoFactor || rec {
		t.Fatalf("right code: %v", err)
	}
	if _, _, err := r.svc.Authenticate(tok); err != nil {
		t.Fatal("the session works")
	}
	// The challenge is used up, and so is the code.
	if _, _, _, err := r.svc.LoginSecondFactor(ch, r.code(s), "", ""); !errors.Is(err, ErrChallengeInvalid) {
		t.Errorf("a used challenge: %v", err)
	}
	ch2 := r.challenge()
	if _, _, _, err := r.svc.LoginSecondFactor(ch2, r.code(s), "", ""); !errors.Is(err, ErrCodeInvalid) {
		t.Errorf("a code works only once (replay): %v", err)
	}
	r.next()
	if _, _, _, err := r.svc.LoginSecondFactor(ch2, r.code(s), "", ""); err != nil {
		t.Errorf("the next period's code: %v", err)
	}
}

func TestChallengeExpiresAndLimitsGuesses(t *testing.T) {
	r := newTF(t)
	s, _ := r.enroll()

	ch := r.challenge()
	for i := 0; i < challengeAttempts-1; i++ {
		if _, _, _, err := r.svc.LoginSecondFactor(ch, "111111", "", ""); !errors.Is(err, ErrCodeInvalid) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	if _, _, _, err := r.svc.LoginSecondFactor(ch, "111111", "", ""); !errors.Is(err, ErrChallengeInvalid) {
		t.Fatalf("the last allowed guess ends the challenge: %v", err)
	}
	if _, _, _, err := r.svc.LoginSecondFactor(ch, r.code(s), "", ""); !errors.Is(err, ErrChallengeInvalid) {
		t.Fatal("after too many guesses even the right code needs a new password entry")
	}

	ch = r.challenge()
	r.clock = r.clock.Add(challengeTTL + time.Second)
	if _, _, _, err := r.svc.LoginSecondFactor(ch, r.code(s), "", ""); !errors.Is(err, ErrChallengeInvalid) {
		t.Errorf("expired: %v", err)
	}
	if _, _, _, err := r.svc.LoginSecondFactor("made-up", "123456", "", ""); !errors.Is(err, ErrChallengeInvalid) {
		t.Error("an unknown challenge")
	}
}

func TestRecoveryCodesWorkOnce(t *testing.T) {
	r := newTF(t)
	_, codes := r.enroll()

	ch := r.challenge()
	tok, _, rec, err := r.svc.LoginSecondFactor(ch, strings.ToUpper(codes[3]), "", "")
	if err != nil || tok == "" || !rec {
		t.Fatalf("recovery code: %v", err)
	}
	if r.svc.RecoveryCodesLeft(r.id) != 9 {
		t.Error("spent")
	}
	ch = r.challenge()
	if _, _, _, err := r.svc.LoginSecondFactor(ch, codes[3], "", ""); !errors.Is(err, ErrCodeInvalid) {
		t.Errorf("a spent recovery code: %v", err)
	}
}

func TestDisableNeedsPasswordAndCode(t *testing.T) {
	r := newTF(t)
	s, _ := r.enroll()
	if err := r.svc.DisableTwoFactor(r.id, "wrong-password", r.code(s)); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password: %v", err)
	}
	if err := r.svc.DisableTwoFactor(r.id, goodPass, "000000"); !errors.Is(err, ErrCodeInvalid) {
		t.Errorf("wrong code: %v", err)
	}
	if err := r.svc.DisableTwoFactor(r.id, goodPass, r.code(s)); err != nil {
		t.Fatal(err)
	}
	if u, _ := r.svc.getUser(r.id); u.TwoFactor || r.svc.RecoveryCodesLeft(r.id) != 0 {
		t.Error("off, codes gone")
	}
	if tok, _, err := r.svc.Login("boss", goodPass, "", ""); err != nil || tok == "" {
		t.Error("the password alone signs in again")
	}
}

func TestAdminRequirement(t *testing.T) {
	r := newTF(t)
	boss, _ := r.svc.getUser(r.id)
	if err := r.svc.SetRequireAdminTwoFactor(true, boss); err == nil {
		t.Fatal("an admin without 2FA must not lock themselves into the setup page")
	}
	s, _ := r.enroll()
	boss, _ = r.svc.getUser(r.id)
	if err := r.svc.SetRequireAdminTwoFactor(true, boss); err != nil {
		t.Fatal(err)
	}

	op, _ := r.svc.CreateUser("ops2", goodPass+"x", RoleAdmin)
	r.svc.db.Exec(`UPDATE users SET must_change_password = 0 WHERE id = ?`, op.ID)
	tok, u, err := r.svc.Login("ops2", goodPass+"x", "", "")
	if err != nil || !u.MustEnrollTwoFactor {
		t.Fatalf("another admin without 2FA must enroll: %+v %v", u, err)
	}
	if u2, _, _ := r.svc.Authenticate(tok); !u2.MustEnrollTwoFactor {
		t.Error("on every request")
	}
	if err := r.svc.DisableTwoFactor(r.id, goodPass, r.code(s)); !errors.Is(err, ErrTwoFactorRequired) {
		t.Errorf("an admin cannot switch it off while it is required: %v", err)
	}

	// The setting survives a restart.
	again := NewService(r.svc.db)
	if !again.RequireAdminTwoFactor() {
		t.Error("persisted")
	}
	viewer, _ := r.svc.CreateUser("vera", goodPass+"y", RoleViewer)
	if again.mustEnroll(viewer) {
		t.Error("only administrators are required")
	}
}

func TestAdminResetEndsTheUsersSessions(t *testing.T) {
	r := newTF(t)
	s, _ := r.enroll()
	tok, _, _, _ := r.svc.LoginSecondFactor(r.challenge(), r.code(s), "", "")
	if err := r.svc.ResetTwoFactor(r.id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.svc.Authenticate(tok); err == nil {
		t.Error("their sessions end")
	}
	if u, _ := r.svc.getUser(r.id); u.TwoFactor {
		t.Error("off")
	}
}

func TestRegenerateRecoveryCodes(t *testing.T) {
	r := newTF(t)
	s, old := r.enroll()
	fresh, err := r.svc.RegenerateRecoveryCodes(r.id, r.code(s))
	if err != nil || len(fresh) != 10 || fresh[0] == old[0] {
		t.Fatalf("%v", err)
	}
	if _, _, _, err := r.svc.LoginSecondFactor(r.challenge(), old[0], "", ""); !errors.Is(err, ErrCodeInvalid) {
		t.Error("old codes stop working")
	}
}
