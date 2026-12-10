package handlers

import (
	"encoding/base32"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 test secret "12345678901234567890" (SHA1), time 59 -> 94287082 (last 6: 287082).
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	code, err := totpCode(secret, 59/30)
	if err != nil || code != "287082" {
		t.Fatalf("code %q %v", code, err)
	}
	now := time.Unix(59, 0)
	st, ok := totpMatch(secret, "287 082", now, 0)
	if !ok {
		t.Fatal("valid code refused")
	}
	if _, ok := totpMatch(secret, "287082", now, st); ok {
		t.Error("code reused")
	}
	if _, ok := totpMatch(secret, "000000", now, 0); ok {
		t.Error("wrong code accepted")
	}
}

// New secrets are 20 random bytes and the setup link carries what authenticator apps need.
func TestTOTPKey(t *testing.T) {
	key, err := newTOTPKey("alice")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(key.Secret())
	if err != nil || len(raw) != 20 {
		t.Fatalf("secret %q: %d bytes, %v", key.Secret(), len(raw), err)
	}
	u, err := url.Parse(key.URL())
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" {
		t.Fatalf("uri %q %v", key.URL(), err)
	}
	q := u.Query()
	for k, v := range map[string]string{"secret": key.Secret(), "issuer": "CMDdy", "period": "30", "digits": "6", "algorithm": "SHA1"} {
		if q.Get(k) != v {
			t.Errorf("uri %s=%q, want %q", k, q.Get(k), v)
		}
	}
	if !strings.Contains(u.Path, "alice") {
		t.Errorf("uri path %q has no account name", u.Path)
	}
	if other, _ := newTOTPKey("alice"); other.Secret() == key.Secret() {
		t.Error("two setups made the same secret")
	}
}

func TestMaintenanceWindow(t *testing.T) {
	now := time.Now()
	m := models.HostMaintenance{Start: now.Add(-time.Hour).Format(time.RFC3339), End: now.Add(time.Hour).Format(time.RFC3339)}
	if !m.ActiveAt(now) {
		t.Error("inside window not active")
	}
	if m.ActiveAt(now.Add(2 * time.Hour)) {
		t.Error("after end still active")
	}
	if m.ActiveAt(now.Add(-2 * time.Hour)) {
		t.Error("before start active")
	}
	m2 := models.HostMaintenance{On: true, Bypass: "10.0.0.0/8\nprivate_ranges", Start: "2026-12-01T02:00"}
	if err := normalizeMaintenance(&m2); err != nil || m2.Bypass != "10.0.0.0/8\nprivate_ranges" {
		t.Fatalf("normalize: %v %+v", err, m2)
	}
	bad := models.HostMaintenance{Bypass: "not-an-ip"}
	if normalizeMaintenance(&bad) == nil {
		t.Error("bad bypass accepted")
	}
	page := renderMaintenancePage(&models.Host{Name: "<x>", Maintenance: models.HostMaintenance{Message: "back <soon>"}})
	if strings.Contains(page, "<soon>") || !strings.Contains(page, "back &lt;soon&gt;") {
		t.Error("message not escaped")
	}
}

func TestPrometheusOutput(t *testing.T) {
	out := statsPrometheus(map[string]any{
		"global": map[string]any{"traffic": map[string]any{"total_requests": int64(5), "error": "x"},
			"requests": map[string]any{"by_outcome": map[string]int64{"blocked_acl": 2}}},
		"hosts": []map[string]any{{"id": int64(3), "name": `A "q"`, "hostnames": []string{"a.example.com"}, "enabled": true,
			"health": map[string]any{"state": "up", "last_ms": 1.5}}},
	})
	for _, want := range []string{
		"cmddy_traffic_total_requests 5",
		`cmddy_requests_by_outcome{outcome="blocked_acl"} 2`,
		`cmddy_host_health_state{host="A \"q\"",hostname="a.example.com",id="3",state="up"} 1`,
		`cmddy_host_health_last_ms{host="A \"q\"",hostname="a.example.com",id="3"} 1.5`,
		"# TYPE cmddy_host_enabled gauge",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "error") {
		t.Error("text field exported")
	}
}

func TestSpikeHit(t *testing.T) {
	if !spikeHit(25, 100, 20, 10) || spikeHit(19, 100, 20, 10) || spikeHit(25, 1000, 20, 10) || spikeHit(5, 0, 1, 1) {
		t.Error("spike thresholds wrong")
	}
}

func TestThrottleShrinkKeepsLockouts(t *testing.T) {
	th := &failThrottle{fails: map[string][]time.Time{}}
	now := time.Now()
	locked := make([]time.Time, throttlePerUser)
	for i := range locked {
		locked[i] = now
	}
	th.fails["u:victim"] = locked
	for i := 0; i < throttleMaxKeys+5; i++ {
		th.fails[fmt.Sprintf("u:spray%d", i)] = []time.Time{now}
	}
	th.shrink(now)
	if len(th.fails["u:victim"]) != throttlePerUser {
		t.Fatal("a flood of user names wiped an active lockout")
	}
	if len(th.fails) > throttleMaxKeys {
		t.Fatalf("map not shrunk: %d", len(th.fails))
	}
}
