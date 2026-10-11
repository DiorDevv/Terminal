package handlers

import (
	"net"
	"net/http"

	"github.com/gin-gonic/gin"

	"squidadmin/backend/internal/squid"
)

// ClientsHandler serves the "connecting devices" page and the PAC file itself.
type ClientsHandler struct {
	store  *squid.ClientStore
	mgr    *squid.Manager
	env    squid.PolicyEnv
	ifaces func() []squid.Iface
}

func NewClientsHandler(store *squid.ClientStore, mgr *squid.Manager, env squid.PolicyEnv, ifaces func() []squid.Iface) *ClientsHandler {
	return &ClientsHandler{store: store, mgr: mgr, env: env, ifaces: ifaces}
}

// current returns the stored configuration, or the default one for this server.
func (h *ClientsHandler) current(content string) (squid.ClientConfig, bool, error) {
	cfg, saved, err := h.store.Get()
	if err != nil || saved {
		return cfg, saved, err
	}
	return squid.DefaultClientConfig(h.ifaces(), squid.ForwardPorts(content)), false, nil
}

func (h *ClientsHandler) respond(c *gin.Context, status int) {
	content, err := h.mgr.ReadConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	cfg, saved, err := h.current(content)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// The PAC file is always offered over plain HTTP: clients fetch it before
	// they could trust the panel's certificate, and the panel serves these two
	// paths without redirecting to HTTPS.
	base := "http://" + pacHost(c.Request.Host, cfg)
	c.JSON(status, gin.H{
		"config":   cfg,
		"saved":    saved,
		"pac":      squid.RenderPAC(cfg),
		"pac_url":  base + "/proxy.pac",
		"wpad_url": base + "/wpad.dat",
		"overview": squid.Overview(content, h.env, h.ifaces()),
	})
}

// pacHost is the address devices should fetch the PAC file from: the one the
// admin opened the panel at, unless that is this machine's loopback (useless
// to every other device), in which case the first proxy's host is used (the
// panel runs on the proxy server) with the panel's port.
func pacHost(requestHost string, cfg squid.ClientConfig) string {
	host, port, err := net.SplitHostPort(requestHost)
	if err != nil {
		host, port = requestHost, ""
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return requestHost
	}
	if len(cfg.Proxies) > 0 {
		if ph, _, err := net.SplitHostPort(cfg.Proxies[0]); err == nil {
			host = ph
		}
	}
	if port == "" {
		return host
	}
	return net.JoinHostPort(host, port)
}

func (h *ClientsHandler) Get(c *gin.Context) { h.respond(c, http.StatusOK) }

func (h *ClientsHandler) Update(c *gin.Context) {
	var in squid.ClientConfig
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if _, err := h.store.Save(in); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	h.respond(c, http.StatusOK)
}

// PAC serves the auto-config file to anyone (no login: browsers fetch it
// before any user exists). It names only the proxy addresses.
func (h *ClientsHandler) PAC(c *gin.Context) {
	content, err := h.mgr.ReadConfig()
	if err != nil {
		c.String(http.StatusServiceUnavailable, "// proxy configuration is not available\n")
		return
	}
	cfg, _, err := h.current(content)
	if err != nil || !cfg.PACEnabled {
		c.String(http.StatusNotFound, "// automatic proxy configuration is switched off\n")
		return
	}
	c.Header("Cache-Control", "public, max-age=300")
	c.Data(http.StatusOK, "application/x-ns-proxy-autoconfig", []byte(squid.RenderPAC(cfg)))
}
