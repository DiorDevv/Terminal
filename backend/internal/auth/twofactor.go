package auth

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"math/big"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Two-factor login: after the password, a six-digit code from an authenticator
// app (or one of ten single-use recovery codes, for a lost phone).

var (
	ErrChallengeInvalid  = errors.New("the sign-in has expired; enter your password again")
	ErrCodeInvalid       = errors.New("the code is not correct")
	ErrTwoFactorEnabled  = errors.New("two-factor login is already on")
	ErrTwoFactorOff      = errors.New("two-factor login is not on")
	ErrNoEnrollment      = errors.New("start the setup first")
	ErrTwoFactorRequired = errors.New("two-factor login is required for administrators")
)

// SecondFactorRequired is returned by Login when the password was right and a
// code is needed: Challenge identifies this half-finished sign-in.
type SecondFactorRequired struct{ Challenge string }

func (e *SecondFactorRequired) Error() string { return "a one-time code is required" }

const (
	challengeTTL      = 5 * time.Minute
	challengeAttempts = 5
	recoveryCodeCount = 10
	// recoveryAlphabet leaves out look-alikes (0/o, 1/l/i).
	recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
)

func (s *Service) newChallenge(userID int64, ip string) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", err
	}
	now := s.now().Unix()
	s.db.Exec(`DELETE FROM login_challenges WHERE created_at <= ?`, now-int64(challengeTTL/time.Second))
	_, err = s.db.Exec(`INSERT INTO login_challenges (token_hash, user_id, created_at, ip) VALUES (?, ?, ?, ?)`,
		hashToken(token), userID, now, ip)
	return token, err
}

// seal / open keep the secret sealed when a box is set.
func (s *Service) seal(v string) (string, error) {
	if s.box == nil {
		return v, nil
	}
	return s.box.Seal(v)
}

func (s *Service) open(v string) (string, error) {
	if s.box == nil {
		return v, nil
	}
	return s.box.OpenOrPlain(v)
}

// checkCode accepts a current TOTP code (once) or an unused recovery code
// (which is then spent). usedRecovery tells which one it was.
func (s *Service) checkCode(userID int64, code string) (usedRecovery bool, err error) {
	var sealed string
	var last int64
	if err := s.db.QueryRow(`SELECT totp_secret, totp_last_step FROM users WHERE id = ?`, userID).Scan(&sealed, &last); err != nil {
		return false, err
	}
	secretB32, err := s.open(sealed)
	if err != nil {
		return false, err
	}
	if step, ok := verifyTOTP(secretB32, code, s.now(), last); ok {
		// Single use: the update only succeeds if no one else took this step.
		res, err := s.db.Exec(`UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, userID, step)
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			return false, nil
		}
		return false, ErrCodeInvalid
	}

	rc := strings.ToLower(normalizeCode(code))
	if len(rc) != 8 {
		return false, ErrCodeInvalid
	}
	rows, err := s.db.Query(`SELECT id, code_hash FROM recovery_codes WHERE user_id = ?`, userID)
	if err != nil {
		return false, err
	}
	type row struct {
		id   int64
		hash string
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.hash); err != nil {
			rows.Close()
			return false, err
		}
		list = append(list, r)
	}
	rows.Close()
	for _, r := range list {
		if bcrypt.CompareHashAndPassword([]byte(r.hash), []byte(rc)) == nil {
			res, err := s.db.Exec(`DELETE FROM recovery_codes WHERE id = ?`, r.id)
			if err != nil {
				return false, err
			}
			if n, _ := res.RowsAffected(); n == 1 {
				return true, nil
			}
		}
	}
	return false, ErrCodeInvalid
}

// LoginSecondFactor finishes a sign-in Login started: the code from the app,
// or a recovery code. A challenge lives five minutes and allows five tries.
func (s *Service) LoginSecondFactor(challenge, code, ip, userAgent string) (token string, user User, usedRecovery bool, err error) {
	var userID, created int64
	var attempts int
	h := hashToken(challenge)
	err = s.db.QueryRow(`SELECT user_id, created_at, attempts FROM login_challenges WHERE token_hash = ?`, h).
		Scan(&userID, &created, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return "", User{}, false, ErrChallengeInvalid
	}
	if err != nil {
		return "", User{}, false, err
	}
	if s.now().Unix()-created > int64(challengeTTL/time.Second) || attempts >= challengeAttempts {
		s.db.Exec(`DELETE FROM login_challenges WHERE token_hash = ?`, h)
		return "", User{}, false, ErrChallengeInvalid
	}
	user, err = s.getUser(userID)
	if err != nil || user.Disabled || !user.TwoFactor {
		s.db.Exec(`DELETE FROM login_challenges WHERE token_hash = ?`, h)
		return "", User{}, false, ErrChallengeInvalid
	}

	usedRecovery, err = s.checkCode(userID, code)
	if errors.Is(err, ErrCodeInvalid) {
		if attempts+1 >= challengeAttempts {
			s.db.Exec(`DELETE FROM login_challenges WHERE token_hash = ?`, h)
			return "", User{}, false, ErrChallengeInvalid
		}
		s.db.Exec(`UPDATE login_challenges SET attempts = attempts + 1 WHERE token_hash = ?`, h)
		return "", User{}, false, ErrCodeInvalid
	}
	if err != nil {
		return "", User{}, false, err
	}
	s.db.Exec(`DELETE FROM login_challenges WHERE token_hash = ?`, h)
	token, user, err = s.openSession(user, ip, userAgent)
	return token, user, usedRecovery, err
}

// BeginTwoFactor creates a new secret for the user (not yet in force) and
// returns it with the otpauth:// address for the QR code.
func (s *Service) BeginTwoFactor(userID int64) (secretB32, uri string, err error) {
	u, err := s.getUser(userID)
	if err != nil {
		return "", "", err
	}
	if u.TwoFactor {
		return "", "", ErrTwoFactorEnabled
	}
	secretB32, err = newTOTPSecret()
	if err != nil {
		return "", "", err
	}
	sealed, err := s.seal(secretB32)
	if err != nil {
		return "", "", err
	}
	if _, err := s.db.Exec(`UPDATE users SET totp_secret = ?, totp_last_step = 0 WHERE id = ?`, sealed, userID); err != nil {
		return "", "", err
	}
	return secretB32, totpURI(s.Issuer, u.Username, secretB32), nil
}

// EnableTwoFactor turns two-factor login on once the first code from the app
// is right, and returns the recovery codes (shown once).
func (s *Service) EnableTwoFactor(userID int64, code string) ([]string, error) {
	u, err := s.getUser(userID)
	if err != nil {
		return nil, err
	}
	if u.TwoFactor {
		return nil, ErrTwoFactorEnabled
	}
	var sealed string
	s.db.QueryRow(`SELECT totp_secret FROM users WHERE id = ?`, userID).Scan(&sealed)
	if sealed == "" {
		return nil, ErrNoEnrollment
	}
	secretB32, err := s.open(sealed)
	if err != nil {
		return nil, err
	}
	step, ok := verifyTOTP(secretB32, code, s.now(), 0)
	if !ok {
		return nil, ErrCodeInvalid
	}
	if _, err := s.db.Exec(`UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?`, step, userID); err != nil {
		return nil, err
	}
	return s.newRecoveryCodes(userID)
}

// DisableTwoFactor needs the password and a code (or a recovery code): a
// stolen session alone cannot remove the second factor.
func (s *Service) DisableTwoFactor(userID int64, password, code string) error {
	u, err := s.getUser(userID)
	if err != nil {
		return err
	}
	if !u.TwoFactor {
		return ErrTwoFactorOff
	}
	if u.Role == RoleAdmin && s.RequireAdminTwoFactor() {
		return ErrTwoFactorRequired
	}
	var hash string
	s.db.QueryRow(`SELECT password_hash FROM users WHERE id = ?`, userID).Scan(&hash)
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return ErrInvalidCredentials
	}
	if _, err := s.checkCode(userID, code); err != nil {
		return err
	}
	return s.clearTwoFactor(userID)
}

func (s *Service) clearTwoFactor(userID int64) error {
	if _, err := s.db.Exec(`UPDATE users SET totp_secret = '', totp_enabled = 0, totp_last_step = 0 WHERE id = ?`, userID); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM recovery_codes WHERE user_id = ?`, userID)
	return err
}

// ResetTwoFactor is the administrator's way out for a user who lost their
// phone and recovery codes: two-factor login is removed and every session of
// that user ends.
func (s *Service) ResetTwoFactor(userID int64) error {
	if _, err := s.getUser(userID); err != nil {
		return err
	}
	if err := s.clearTwoFactor(userID); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

// RegenerateRecoveryCodes replaces the recovery codes (the old ones stop
// working) after a code from the app.
func (s *Service) RegenerateRecoveryCodes(userID int64, code string) ([]string, error) {
	u, err := s.getUser(userID)
	if err != nil {
		return nil, err
	}
	if !u.TwoFactor {
		return nil, ErrTwoFactorOff
	}
	if _, err := s.checkCode(userID, code); err != nil {
		return nil, err
	}
	return s.newRecoveryCodes(userID)
}

// RecoveryCodesLeft is how many unused recovery codes the user has.
func (s *Service) RecoveryCodesLeft(userID int64) int {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?`, userID).Scan(&n)
	return n
}

func (s *Service) newRecoveryCodes(userID int64) ([]string, error) {
	codes := make([]string, recoveryCodeCount)
	hashes := make([]string, recoveryCodeCount)
	for i := range codes {
		var b strings.Builder
		for j := 0; j < 8; j++ {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(recoveryAlphabet))))
			if err != nil {
				return nil, err
			}
			b.WriteByte(recoveryAlphabet[n.Int64()])
		}
		code := b.String()
		h, err := bcrypt.GenerateFromPassword([]byte(code), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		codes[i], hashes[i] = code[:4]+"-"+code[4:], string(h)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return nil, err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(`INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)`, userID, h); err != nil {
			return nil, err
		}
	}
	return codes, tx.Commit()
}

// RequireAdminTwoFactor reports whether administrators must use two-factor login.
func (s *Service) RequireAdminTwoFactor() bool { return s.requireAdmin2FA.Load() }

// SetRequireAdminTwoFactor switches the requirement. Turning it on is refused
// while the caller (an administrator) has no two-factor login of their own:
// they would be locked into the setup page by their own click.
func (s *Service) SetRequireAdminTwoFactor(on bool, by User) error {
	if on && !by.TwoFactor {
		return errors.New("turn on two-factor login for your own account first")
	}
	v := "0"
	if on {
		v = "1"
	}
	if _, err := s.db.Exec(`INSERT INTO panel_settings (key, value) VALUES ('require_admin_2fa', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, v); err != nil {
		return err
	}
	s.requireAdmin2FA.Store(on)
	return nil
}

func (s *Service) mustEnroll(u User) bool {
	return u.Role == RoleAdmin && !u.TwoFactor && s.requireAdmin2FA.Load()
}
