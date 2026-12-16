package health

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/hoststats"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestStatusSpec(t *testing.T) {
	for _, c := range []struct {
		code int
		spec string
		want bool
	}{{200, "200-399", true}, {404, "200-399", false}, {204, "200,204", true}, {503, "5xx", true}, {301, "2xx", false}} {
		if got := statusMatches(c.code, c.spec); got != c.want {
			t.Errorf("%d %s = %v", c.code, c.spec, got)
		}
	}
	if ValidStatusSpec("200-abc") || !ValidStatusSpec("200, 3xx, 401-403") {
		t.Fatal("ValidStatusSpec")
	}
}

func TestEffective(t *testing.T) {
	gs := models.DefaultHealthSettings()
	gs.Mode = models.HealthTCP
	h := &models.Host{ID: 1, Enabled: true, Type: "reverse_proxy", DestScheme: "https", DestHost: "10.0.0.5, 10.0.0.6:9000", DestPort: "8443"}
	c := Effective(h, gs)
	if c.Mode != "tcp" || strings.Join(c.Targets, ",") != "10.0.0.5:8443,10.0.0.6:9000" {
		t.Fatalf("%+v", c)
	}
	h.Health = models.HostHealth{Mode: "http", Target: "/health", ExpectBody: "ok", IntervalSec: 10, DownPage: "off"}
	c = Effective(h, gs)
	if !c.ByCaddy || c.URI != "/health" || c.Targets[0] != "10.0.0.5:8443" || c.Interval != 10*time.Second || c.PageEnabled || c.ExpectBody != "ok" {
		t.Fatalf("%+v", c)
	}
	h.Health = models.HostHealth{Mode: "ping"}
	if c = Effective(h, gs); c.Targets[0] != "10.0.0.5" {
		t.Fatalf("%+v", c)
	}
	static := &models.Host{Enabled: true, Type: "static"}
	if Effective(static, gs).Mode != "off" {
		t.Fatal("static host should default to off")
	}
}

func TestProbesAndMonitor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte("status: ok"))
			return
		}
		w.WriteHeader(500)
	}))
	defer srv.Close()
	ctx := context.Background()
	c := Config{Mode: "http", Targets: []string{srv.URL + "/health"}, Timeout: 2 * time.Second, ExpectStatus: "200", ExpectBody: "ok"}
	if r := CheckOnce(ctx, c); !r.OK {
		t.Fatalf("http ok: %+v", r)
	}
	c.Targets = []string{srv.URL + "/bad"}
	if r := CheckOnce(ctx, c); r.OK || !strings.Contains(r.Error, "500") {
		t.Fatalf("http bad: %+v", r)
	}
	addr := srv.Listener.Addr().String()
	if r := CheckOnce(ctx, Config{Mode: "tcp", Targets: []string{addr}, Timeout: time.Second}); !r.OK {
		t.Fatalf("tcp: %+v", r)
	}
	// a closed port
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()
	if r := CheckOnce(ctx, Config{Mode: "tcp", Targets: []string{dead}, Timeout: time.Second}); r.OK {
		t.Fatal("dead port reported up")
	}

	// Monitor: down -> page file -> up removes it.
	dir := t.TempDir()
	db, err := database.New(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	host, port, _ := net.SplitHostPort(dead)
	id, _ := db.CreateHost(&models.Host{Name: "Emby", Hostnames: "emby.example.com", Type: "reverse_proxy", Enabled: true, DestScheme: "http", DestHost: host, DestPort: port,
		Health: models.HostHealth{DownAfterSec: 1}})
	gs := models.DefaultHealthSettings()
	gs.Mode = models.HealthTCP // checked by CMDdy, not Caddy
	gs.TCP.FailThreshold = 1
	_ = db.SaveHealthSettings(gs)
	rec := hoststats.New(db)
	m := NewMonitor(db, dir, rec)
	st, err := m.CheckNow(id)
	if err != nil || st.State != "down" {
		t.Fatalf("expected down: %+v %v", st, err)
	}
	time.Sleep(1100 * time.Millisecond)
	st, _ = m.CheckNow(id)
	page := filepath.Join(PageDir(dir), PageFile(id))
	if !st.PageShown {
		t.Fatalf("page not shown: %+v", st)
	}
	data, err := os.ReadFile(page)
	if err != nil || !strings.Contains(string(data), "Emby") {
		t.Fatalf("page: %v %s", err, data)
	}
	// Bring the backend up on that port.
	l2, err := net.Listen("tcp", dead)
	if err != nil {
		t.Skip("port reuse not possible:", err)
	}
	defer l2.Close()
	st, _ = m.CheckNow(id)
	if st.State != "up" || st.PageShown {
		t.Fatalf("expected up: %+v", st)
	}
	if _, err := os.Stat(page); !os.IsNotExist(err) {
		t.Fatal("page file still there")
	}
	ev, _ := db.HealthEvents(id, time.Unix(0, 0), 10)
	if len(ev) != 2 || ev[0].State != "up" || ev[1].State != "down" {
		t.Fatalf("events %+v", ev)
	}
	_ = rec.Flush()
	_, tot, _ := rec.History(id, "hour")
	if tot.HcOK != 1 || tot.HcFail != 2 {
		t.Fatalf("health stats %+v", tot)
	}
}

// The built-in default is a TCP connect for every host except layer 4 UDP ones (off);
// each kind only gets the check types it allows.
func TestDefaultModes(t *testing.T) {
	gs := models.DefaultHealthSettings()
	if gs.Mode != models.HealthTCP || (models.HealthSettings{}).Normalized().Mode != models.HealthTCP {
		t.Fatalf("default mode %q", gs.Mode)
	}
	if (models.HealthSettings{Mode: models.HealthHTTP}).Normalized().Mode != models.HealthTCP {
		t.Error("a global HTTP active check (no per-host path) should fall back to TCP")
	}
	web := &models.Host{Enabled: true, Type: "reverse_proxy", DestScheme: "http", DestHost: "10.0.0.5", DestPort: "8080"}
	if c := Effective(web, gs); c.Mode != models.HealthTCP || c.ByCaddy {
		t.Errorf("proxy host: %+v", c)
	}
	tcp := &models.Host{Enabled: true, Type: "l4", L4Protocol: "tcp", DestHost: "10.0.0.6", DestPort: "5432"}
	if c := Effective(tcp, gs); c.Mode != models.HealthTCP || strings.Join(c.Targets, ",") != "10.0.0.6:5432" {
		t.Errorf("l4 tcp host: %+v", c)
	}
	udp := &models.Host{Enabled: true, Type: "l4", L4Protocol: "udp", DestHost: "10.0.0.7", DestPort: "53"}
	if c := Effective(udp, gs); c.Mode != models.HealthOff {
		t.Errorf("l4 udp host: %+v", c)
	}
	udp.Health.Mode = models.HealthPing // not allowed for UDP: falls back to off
	if c := Effective(udp, gs); c.Mode != models.HealthOff {
		t.Errorf("ping on udp host: %+v", c)
	}
	tcp.Health.Mode = models.HealthHTTP // HTTP checks are not allowed on layer 4
	if m := ResolveMode(tcp, gs); m != models.HealthTCP {
		t.Errorf("http on l4 tcp host resolved to %q", m)
	}
	tcp.Health.Mode = ""
	gs.Mode = models.HealthHTTPPassive
	if m := ResolveMode(tcp, gs); m != models.HealthL4Passive {
		t.Errorf("global HTTP passive on l4 tcp host resolved to %q", m)
	}
	gs.Mode = models.HealthOff
	if c := Effective(tcp, gs); c.Mode != models.HealthOff {
		t.Errorf("global off should stay off for l4: %+v", c)
	}
	for kind, want := range map[string]string{
		models.HealthKindHTTP:  ",http,http_passive,tcp,ping,off",
		models.HealthKindL4TCP: ",l4_passive,tcp,ping,off",
		models.HealthKindL4UDP: ",off,l4_passive",
		models.HealthKindRoute: ",http,http_passive,tcp,ping,off",
		"global":               "tcp,http_passive,ping,off",
	} {
		if got := strings.Join(models.HealthModesFor(kind), ","); got != want {
			t.Errorf("%s modes %q, want %q", kind, got, want)
		}
	}
}

// Old saved settings map onto the per-type defaults and the new reload modes.
func TestLegacySettings(t *testing.T) {
	s := models.HealthSettings{Mode: "http", IntervalSec: 60, TimeoutSec: 9, FailThreshold: 4, ExpectStatus: "200-399", AutoApply: "never"}.Normalized()
	if s.Mode != models.HealthTCP || s.TCP.IntervalSec != 60 || s.TCP.FailThreshold != 4 || s.Ping.TimeoutSec != 9 ||
		s.HTTPActive.IntervalSec != 60 || s.HTTPActive.ExpectStatus != "200-399" || s.AutoApply != models.AutoApplyDisabled {
		t.Fatalf("%+v", s)
	}
	for old, want := range map[string]string{"": models.AutoApplyTemp, "idle": models.AutoApplyClean, "always": models.AutoApplyAll, "apply_all": models.AutoApplyAll} {
		if got := models.NormalizeAutoApply(old); got != want {
			t.Errorf("%q -> %q, want %q", old, got, want)
		}
	}
}

// A redirect host has no backend: the global default check leaves it alone, even with
// upstreams left over from an earlier type.
func TestRedirectHostNotChecked(t *testing.T) {
	h := &models.Host{Type: models.TypeRedirect, Enabled: true, DestHost: "10.0.0.5", DestPort: "80", RedirectTo: "https://example.com"}
	if c := Effective(h, models.DefaultHealthSettings()); c.Mode != models.HealthOff {
		t.Errorf("redirect host checked with mode %q", c.Mode)
	}
}
