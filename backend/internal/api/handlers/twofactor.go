package handlers

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	qrcode "github.com/skip2/go-qrcode"

	"squidadmin/backend/internal/audit"
	"squidadmin/backend/internal/auth"
)

// twoFactorError maps the service's errors. None of them is a 401: the
// front-end treats 401 as "session gone" and would sign the user out.
func twoFactorError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, auth.ErrCodeInvalid), errors.Is(err, auth.ErrInvalidCredentials):
		msg := err.Error()
		if errors.Is(err, auth.ErrInvalidCredentials) {
			msg = "the password is not correct"
		}
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": msg, "code": "invalid_code"})
	case errors.Is(err, auth.ErrTwoFactorEnabled), errors.Is(err, auth.ErrTwoFactorOff),
		errors.Is(err, auth.ErrNoEnrollment), errors.Is(err, auth.ErrTwoFactorRequired):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

type secondFactorRequest struct {
	Challenge string `json:"challenge" binding:"required"`
	Code      string `json:"code" binding:"required"`
}

// LoginSecondFactor finishes a sign-in with the code from the app (or a
// recovery code). The challenge comes from POST /auth/login.
func (h *AuthHandler) LoginSecondFactor(c *gin.Context) {
	var req secondFactorRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "challenge and code are required"})
		return
	}
	entry := audit.Entry{IP: c.ClientIP(), Action: "LOGIN 2FA"}
	token, user, recovery, err := h.svc.LoginSecondFactor(req.Challenge, req.Code, c.ClientIP(), c.GetHeader("User-Agent"))
	switch {
	case errors.Is(err, auth.ErrChallengeInvalid):
		entry.Status, entry.Detail = http.StatusUnauthorized, "sign-in expired or too many wrong codes"
		h.audit.Record(entry)
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error(), "code": "challenge_invalid"})
		return
	case errors.Is(err, auth.ErrCodeInvalid):
		entry.Status, entry.Detail = http.StatusUnauthorized, "wrong code"
		h.audit.Record(entry)
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error(), "code": "invalid_code"})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "login failed"})
		return
	}
	entry.Username, entry.Status = user.Username, http.StatusOK
	if recovery {
		entry.Detail = "signed in with a recovery code (" + strconv.Itoa(h.svc.RecoveryCodesLeft(user.ID)) + " left)"
	}
	h.audit.Record(entry)
	h.setCookie(c, token, int((7 * 24 * time.Hour).Seconds()))
	c.JSON(http.StatusOK, gin.H{"user": user, "recovery_codes_left": h.svc.RecoveryCodesLeft(user.ID), "used_recovery_code": recovery})
}

func (h *AuthHandler) TwoFactorStatus(c *gin.Context) {
	u := currentUser(c)
	c.JSON(http.StatusOK, gin.H{
		"enabled":             u.TwoFactor,
		"recovery_codes_left": h.svc.RecoveryCodesLeft(u.ID),
		"required":            u.Role == auth.RoleAdmin && h.svc.RequireAdminTwoFactor(),
	})
}

// TwoFactorSetup starts enrolling: a new secret (not yet in force) as text and
// as a QR code for the authenticator app.
func (h *AuthHandler) TwoFactorSetup(c *gin.Context) {
	secretB32, uri, err := h.svc.BeginTwoFactor(currentUser(c).ID)
	if err != nil {
		twoFactorError(c, err)
		return
	}
	png, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"secret": secretB32,
		"uri":    uri,
		"qr":     "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	})
}

type codeRequest struct {
	Code string `json:"code" binding:"required"`
}

func (h *AuthHandler) TwoFactorEnable(c *gin.Context) {
	var req codeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "code is required"})
		return
	}
	codes, err := h.svc.EnableTwoFactor(currentUser(c).ID, req.Code)
	if err != nil {
		twoFactorError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"status": "enabled", "recovery_codes": codes})
}

type disableRequest struct {
	Password string `json:"password" binding:"required"`
	Code     string `json:"code" binding:"required"`
}

func (h *AuthHandler) TwoFactorDisable(c *gin.Context) {
	var req disableRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password and code are required"})
		return
	}
	if err := h.svc.DisableTwoFactor(currentUser(c).ID, req.Password, req.Code); err != nil {
		twoFactorError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "disabled"})
}

func (h *AuthHandler) TwoFactorRecoveryCodes(c *gin.Context) {
	var req codeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "code is required"})
		return
	}
	codes, err := h.svc.RegenerateRecoveryCodes(currentUser(c).ID, req.Code)
	if err != nil {
		twoFactorError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"recovery_codes": codes})
}

// ResetTwoFactor removes another user's second factor (lost phone) and ends
// their sessions. Audited like every admin action.
func (h *PanelUsersHandler) ResetTwoFactor(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	if id == currentUser(c).ID {
		c.JSON(http.StatusConflict, gin.H{"error": "use your own account settings to change your two-factor login"})
		return
	}
	if err := h.svc.ResetTwoFactor(id); err != nil {
		if errors.Is(err, auth.ErrUserMissing) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "two-factor login removed; the user is signed out"})
}

func (h *PanelUsersHandler) Security(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"require_admin_2fa": h.svc.RequireAdminTwoFactor()})
}

type securityRequest struct {
	RequireAdmin2FA *bool `json:"require_admin_2fa" binding:"required"`
}

func (h *PanelUsersHandler) SetSecurity(c *gin.Context) {
	var req securityRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "require_admin_2fa (bool) is required"})
		return
	}
	if err := h.svc.SetRequireAdminTwoFactor(*req.RequireAdmin2FA, currentUser(c)); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"require_admin_2fa": h.svc.RequireAdminTwoFactor()})
}
