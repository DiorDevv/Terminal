package handlers

import (
	"testing"

	"squidadmin/backend/internal/squid"
)

func TestPACHostNeverPointsDevicesAtTheirOwnLoopback(t *testing.T) {
	cfg := squid.ClientConfig{Proxies: []string{"proxy.corp.local:3128"}}
	for in, want := range map[string]string{
		"panel.corp.local:8080": "panel.corp.local:8080",
		"10.0.0.5:8080":         "10.0.0.5:8080",
		"localhost:8080":        "proxy.corp.local:8080",
		"127.0.0.1:8080":        "proxy.corp.local:8080",
		"[::1]:8080":            "proxy.corp.local:8080",
		"localhost":             "proxy.corp.local",
	} {
		if got := pacHost(in, cfg); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
