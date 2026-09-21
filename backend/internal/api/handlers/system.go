package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"squidadmin/backend/internal/doctor"
)

// SystemHandler reports on the machine the panel runs on.
type SystemHandler struct {
	env doctor.Env
}

func NewSystemHandler(env doctor.Env) *SystemHandler {
	return &SystemHandler{env: env}
}

// Check runs the environment checks (see package doctor). The result names
// paths and privileges of the host, hence admin only.
func (h *SystemHandler) Check(c *gin.Context) {
	c.JSON(http.StatusOK, doctor.Run(c.Request.Context(), h.env))
}
