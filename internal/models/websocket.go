package models

import (
	"strings"
	"time"
)

// IsUpgrade reports whether an access log entry is an upgraded connection (WebSocket):
// status 101, or a request that asked for a WebSocket upgrade.
func IsUpgrade(status int, headers map[string][]string) bool {
	if status == 101 {
		return true
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Upgrade") {
			for _, x := range v {
				if strings.EqualFold(strings.TrimSpace(x), "websocket") {
					return true
				}
			}
		}
	}
	return false
}

// WSConn is a WebSocket connection seen in a host's access log.
type WSConn struct {
	ClientIP string    `json:"client_ip"`
	Path     string    `json:"path"`
	Closed   time.Time `json:"logged_at"`
	Seconds  float64   `json:"seconds"` // how long it was open when logged
	Status   int       `json:"status"`
}
