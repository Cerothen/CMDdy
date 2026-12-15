package threat

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func logLine(ip, host, uri string, status int) string {
	return fmt.Sprintf(`{"level":"info","logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"%s","host":"%s","uri":"%s"},"status":%d}`, ip, host, uri, status)
}

func setup(t *testing.T, ts models.ThreatSettings, host models.Host) (*Engine, *database.DB, int64, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := database.New(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	host.Enabled = true
	id, err := db.CreateHost(&host)
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(db, dir)
	e.Refresh()
	return e, db, id, dir
}

func TestEngineBansAfterMaxRetry(t *testing.T) {
	ts := models.DefaultThreatSettings()
	ts.Policy = models.BanPolicy{MaxRetry: 3, FindTime: 60, BanTime: 120, StatusCodes: "401\n5xx", Paths: "/wp-login*"}
	e, db, id, dir := setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com\n*.dev.example.com", Type: "reverse_proxy", Fail2BanMode: "on"})

	e.HandleLogLine(logLine("203.0.113.9", "app.example.com:443", "/login", 401))
	e.HandleLogLine(logLine("203.0.113.9", "app.example.com", "/ok", 200))
	e.HandleLogLine(logLine("203.0.113.9", "x.dev.example.com", "/", 503))
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned too early: %+v", bans)
	}
	e.HandleLogLine(logLine("203.0.113.9", "app.example.com", "/wp-login.php?x=1", 200))
	bans, _ := db.ActiveBans()
	if len(bans) != 1 || bans[0].IP != "203.0.113.9" || bans[0].HostID != 0 || bans[0].ExpiresAt == nil {
		t.Fatalf("bans = %+v", bans)
	}
	if d := time.Until(*bans[0].ExpiresAt); d < 100*time.Second || d > 130*time.Second {
		t.Errorf("ban duration %v", d)
	}
	data, _ := os.ReadFile(BanFile(dir, id))
	if strings.TrimSpace(string(data)) != "203.0.113.9" {
		t.Errorf("ban file = %q", data)
	}
	// Requests from the banned IP are counted as blocked.
	e.HandleLogLine(logLine("203.0.113.9", "app.example.com", "/", 0))
	if s := e.Summary(); s.ActiveBans != 1 || s.BlockedTotal != 1 || s.BansLast24h != 1 {
		t.Errorf("summary = %+v", s)
	}
	if n, err := e.Unban("203.0.113.9", -1, "admin"); err != nil || n != 1 {
		t.Fatalf("unban: %d %v", n, err)
	}
	data, _ = os.ReadFile(BanFile(dir, id))
	if strings.TrimSpace(string(data)) != "" {
		t.Errorf("ban file after unban = %q", data)
	}
}

func TestEngineIgnoresWhitelistAndLAN(t *testing.T) {
	ts := models.DefaultThreatSettings()
	ts.Policy.MaxRetry = 1
	ts.IgnoreIPs = "198.51.100.0/24"
	e, db, _, _ := setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Fail2BanMode: "on",
		Threat: models.HostThreat{IgnoreIPs: "203.0.113.5"}})
	for _, ip := range []string{"192.168.1.20", "10.0.0.1", "198.51.100.77", "203.0.113.5", "::1"} {
		e.HandleLogLine(logLine(ip, "app.example.com", "/", 401))
	}
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("whitelisted IPs banned: %+v", bans)
	}
	e.HandleLogLine(logLine("203.0.113.6", "app.example.com", "/", 401))
	if bans, _ := db.ActiveBans(); len(bans) != 1 {
		t.Fatalf("expected one ban, got %+v", bans)
	}
}

func TestEngineHostOverrideScopeAndRepeat(t *testing.T) {
	ts := models.DefaultThreatSettings()
	ts.BanScope = "host"
	ts.MaxBanTime = 3600
	e, db, id, _ := setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Fail2BanMode: "on",
		Threat: models.HostThreat{OverridePolicy: true, Policy: models.BanPolicy{MaxRetry: 2, FindTime: 60, BanTime: 600, StatusCodes: "404"}}})
	for i := 0; i < 2; i++ {
		e.HandleLogLine(logLine("203.0.113.7", "app.example.com", "/x", 404))
	}
	bans, _ := db.ActiveBans()
	if len(bans) != 1 || bans[0].HostID != id {
		t.Fatalf("bans = %+v", bans)
	}
	_, _ = e.Unban("203.0.113.7", -1, "t")
	for i := 0; i < 2; i++ {
		e.HandleLogLine(logLine("203.0.113.7", "app.example.com", "/x", 404))
	}
	bans, _ = db.ActiveBans()
	if len(bans) != 1 || time.Until(*bans[0].ExpiresAt) < 1100*time.Second {
		t.Fatalf("repeat offender should get a doubled ban: %+v", bans)
	}
	// Disabled hosts and other hostnames are ignored.
	e.HandleLogLine(logLine("203.0.113.8", "other.example.com", "/x", 404))
	e.HandleLogLine(logLine("203.0.113.8", "other.example.com", "/x", 404))
	if bans, _ := db.ActiveBans(); len(bans) != 1 {
		t.Fatalf("unexpected bans: %+v", bans)
	}
}

func TestManualPermanentBan(t *testing.T) {
	e, db, _, _ := setup(t, models.DefaultThreatSettings(), models.Host{Name: "App", Hostnames: "a.example.com", Type: "reverse_proxy", Fail2BanMode: "on"})
	if _, err := e.Ban("not-an-ip", 0, "", "manual", 0, 0); err == nil {
		t.Fatal("invalid IP accepted")
	}
	b, err := e.Ban("2001:db8::1", 0, "manual", "manual", 0, 0)
	if err != nil || b.ExpiresAt != nil {
		t.Fatalf("ban %+v %v", b, err)
	}
	if bans, _ := db.ActiveBans(); len(bans) != 1 {
		t.Fatalf("active = %+v", bans)
	}
}

// TestCatchAllBanFile checks that the ban file of the catch-all sites (host 0) holds the
// global bans and not the ones of a single host.
func TestCatchAllBanFile(t *testing.T) {
	e, _, id, dir := setup(t, models.DefaultThreatSettings(), models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Fail2BanMode: "on"})
	if _, err := e.Ban("203.0.113.7", 0, "global", "manual", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ban("203.0.113.8", id, "host only", "manual", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(BanFile(dir, 0))
	if strings.TrimSpace(string(data)) != "203.0.113.7" {
		t.Errorf("catch-all ban file = %q", data)
	}
	data, _ = os.ReadFile(BanFile(dir, id))
	if strings.TrimSpace(string(data)) != "203.0.113.7\n203.0.113.8" {
		t.Errorf("host ban file = %q", data)
	}
}

func TestEngineIdleWithoutFail2BanPlugin(t *testing.T) {
	ts := models.DefaultThreatSettings()
	ts.Policy = models.BanPolicy{MaxRetry: 1, FindTime: 60, BanTime: 120, StatusCodes: "401"}
	e, db, id, dir := setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Fail2BanMode: "on"})
	have := false
	e.SetSupported(func() (bool, bool) { return have, true })
	// setup's first refresh (plugin state unknown) already wrote the host's ban file.
	_ = os.Remove(BanFile(dir, id))
	e.Refresh()
	e.HandleLogLine(logLine("203.0.113.9", "app.example.com", "/", 401))
	e.HandleLogLine(logLine("203.0.113.9", "app.example.com", "/wp-admin/install.php", 404))
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned while Caddy can't enforce it: %+v", bans)
	}
	s := e.Summary()
	if !s.PluginMissing || s.EngineEnabled || s.HostsProtected != 0 || s.FailuresTotal != 0 {
		t.Errorf("summary while plugin missing = %+v", s)
	}
	if !e.PluginMissing() {
		t.Error("PluginMissing() = false")
	}
	if _, err := os.Stat(BanFile(dir, id)); err == nil {
		t.Error("ban file written while plugin missing")
	}
	// Unknown (no module list yet) is not treated as missing.
	e.SetSupported(func() (bool, bool) { return false, false })
	e.Refresh()
	if e.PluginMissing() {
		t.Error("unknown plugin state treated as missing")
	}
	// Once Caddy has the plugin, the engine works again.
	have = true
	e.SetSupported(func() (bool, bool) { return have, true })
	e.Refresh()
	e.HandleLogLine(logLine("203.0.113.9", "app.example.com", "/", 401))
	if bans, _ := db.ActiveBans(); len(bans) != 1 {
		t.Fatalf("expected a ban with the plugin, got %+v", bans)
	}
	if s := e.Summary(); s.PluginMissing || !s.EngineEnabled || s.HostsProtected != 1 {
		t.Errorf("summary with plugin = %+v", s)
	}
}

// TestRangeBan: a CIDR range ban blocks every address inside it in the engine, stays out
// of the ban file (caddy-fail2ban matches exact addresses only) and reports a change.
func TestRangeBan(t *testing.T) {
	e, _, id, dir := setup(t, models.DefaultThreatSettings(), models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Fail2BanMode: "on"})
	changed := make(chan struct{}, 4)
	e.OnRangesChange = func() { changed <- struct{}{} }
	b, err := e.Ban("203.0.113.77/24", 0, "range", "manual", time.Hour, 0)
	if err != nil || b.IP != "203.0.113.0/24" {
		t.Fatalf("ban %+v %v", b, err)
	}
	if _, err := e.Ban("198.51.100.9", 0, "one", "manual", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("no range change reported")
	}
	data, _ := os.ReadFile(BanFile(dir, id))
	if strings.TrimSpace(string(data)) != "198.51.100.9" {
		t.Errorf("ban file = %q", data)
	}
	e.mu.Lock()
	in, out := e.bannedLocked("203.0.113.200", id, time.Now()), e.bannedLocked("203.0.114.1", id, time.Now())
	e.mu.Unlock()
	if !in || out {
		t.Errorf("banned inside %v outside %v", in, out)
	}
	if _, err := e.Ban("0.0.0.0/0", 0, "", "manual", 0, 0); err == nil {
		t.Error("ban of every address accepted")
	}
	if n, err := e.Unban("203.0.113.5/24", -1, "test"); err != nil || n != 1 {
		t.Fatalf("unban range: %d %v", n, err)
	}
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("no range change reported after unban")
	}
}

// TestExcludeGlobalBans: a host with fail2ban "on" can leave out the bans of every host;
// a host that inherits fail2ban always takes them.
func TestExcludeGlobalBans(t *testing.T) {
	e, db, own, dir := setup(t, models.DefaultThreatSettings(), models.Host{Name: "Own", Hostnames: "own.example.com", Type: "reverse_proxy",
		Fail2BanMode: "on", Threat: models.HostThreat{ExcludeGlobalBans: true}})
	gs, _ := db.GetGlobalSettings()
	gs.Fail2BanAllHosts = true
	if err := db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	inh, err := db.CreateHost(&models.Host{Name: "Inherit", Hostnames: "inherit.example.com", Type: "reverse_proxy", Enabled: true,
		Threat: models.HostThreat{ExcludeGlobalBans: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ban("203.0.113.7", 0, "global", "manual", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ban("203.0.113.8", own, "own", "manual", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int64]string{own: "203.0.113.8", inh: "203.0.113.7"} {
		data, _ := os.ReadFile(BanFile(dir, id))
		if strings.TrimSpace(string(data)) != want {
			t.Errorf("host %d ban file = %q, want %q", id, data, want)
		}
	}
}
