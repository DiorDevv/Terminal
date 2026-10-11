package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"

	"squidadmin/backend/internal/backup"
)

// BackupHandler makes, lists and restores backups. Everything here is admin
// only: a backup holds password hashes and the alert channel secrets.
type BackupHandler struct {
	svc       *backup.Service
	autoHours int
}

func NewBackupHandler(svc *backup.Service, autoHours int) *BackupHandler {
	return &BackupHandler{svc: svc, autoHours: autoHours}
}

func (h *BackupHandler) List(c *gin.Context) {
	list, err := h.svc.List()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"backups": list, "auto_hours": h.autoHours})
}

func (h *BackupHandler) Create(c *gin.Context) {
	b, err := h.svc.Create(backup.KindManual)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"backup": b})
}

// Download sends a stored backup. It is a POST so that it is audited like
// every other action: the file is as sensitive as the database itself.
func (h *BackupHandler) Download(c *gin.Context) {
	p, err := h.svc.Path(c.Param("name"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.FileAttachment(p, c.Param("name"))
}

func (h *BackupHandler) Delete(c *gin.Context) {
	if err := h.svc.Delete(c.Param("name")); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, backup.ErrNotFound) {
			status = http.StatusNotFound
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

// PreviewStored and RestoreStored work on a backup kept on the server;
// PreviewUpload and RestoreUpload on one sent with the request (multipart
// field "file"; options as JSON in field "options").

func (h *BackupHandler) PreviewStored(c *gin.Context) {
	h.withStored(c, func(a *backup.Archive) { h.preview(c, a) })
}

func (h *BackupHandler) RestoreStored(c *gin.Context) {
	var opts backup.Options
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&opts); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid options"})
			return
		}
	}
	h.withStored(c, func(a *backup.Archive) { h.restore(c, a, opts) })
}

func (h *BackupHandler) PreviewUpload(c *gin.Context) {
	h.withUpload(c, func(a *backup.Archive) { h.preview(c, a) })
}

func (h *BackupHandler) RestoreUpload(c *gin.Context) {
	var opts backup.Options
	if raw := c.PostForm("options"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &opts); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid options"})
			return
		}
	}
	h.withUpload(c, func(a *backup.Archive) { h.restore(c, a, opts) })
}

func (h *BackupHandler) withStored(c *gin.Context, fn func(*backup.Archive)) {
	p, err := h.svc.Path(c.Param("name"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	f, err := os.Open(p)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer f.Close()
	h.withReader(c, f, fn)
}

func (h *BackupHandler) withUpload(c *gin.Context, fn func(*backup.Archive)) {
	fh, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "attach the backup file (field \"file\")"})
		return
	}
	f, err := fh.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defer f.Close()
	h.withReader(c, f, fn)
}

func (h *BackupHandler) withReader(c *gin.Context, r io.Reader, fn func(*backup.Archive)) {
	a, err := h.svc.Open(r)
	if err != nil {
		respondBackupError(c, err)
		return
	}
	defer a.Close()
	fn(a)
}

func (h *BackupHandler) preview(c *gin.Context, a *backup.Archive) {
	p, err := h.svc.Preview(a)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, p)
}

func (h *BackupHandler) restore(c *gin.Context, a *backup.Archive, opts backup.Options) {
	res, err := h.svc.Restore(a, opts)
	if err != nil {
		// The safety backup (if one was made) is named so the way back is clear.
		var inv *backup.InvalidError
		status := http.StatusInternalServerError
		if errors.As(err, &inv) {
			status = http.StatusUnprocessableEntity
		}
		c.JSON(status, gin.H{"error": err.Error(), "safety_backup": res.SafetyBackup})
		return
	}
	c.JSON(http.StatusOK, res)
}

func respondBackupError(c *gin.Context, err error) {
	var inv *backup.InvalidError
	if errors.As(err, &inv) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "the file is too large"})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
}
