package handlers

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestValidateTunnel(t *testing.T) {
	s := models.DefaultTunnelSettings()
	s.Enabled, s.Host, s.User, s.KeyFile = true, "vps.example.com", "tun", "/k"
	if err := validateTunnel(s, 2019); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	bad := s
	bad.Host = "-oProxyCommand=evil"
	if validateTunnel(bad, 2019) == nil {
		t.Fatal("option-like host accepted")
	}
	bad = s
	bad.Forwards = []models.TunnelForward{{RemoteBind: "0.0.0.0", RemotePort: 2019, LocalPort: 2019}}
	if validateTunnel(bad, 2019) == nil {
		t.Fatal("admin API port forward accepted")
	}
}

func TestLoginThrottle(t *testing.T) {
	th := &failThrottle{fails: map[string][]time.Time{}}
	r := httptest.NewRequest("POST", "/api/login", nil)
	for i := 0; i < throttlePerUser; i++ {
		if th.blocked(r, "admin") > 0 {
			t.Fatalf("blocked after %d failures", i)
		}
		th.fail(r, "admin")
	}
	if th.blocked(r, "admin") == 0 {
		t.Fatal("not blocked after too many failures")
	}
	if th.blocked(r, "someone-else") > 0 {
		t.Fatal("other user blocked by the per-user limit")
	}
}
