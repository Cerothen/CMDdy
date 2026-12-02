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
	if c.Targets[0] != "https://10.0.0.5:8443/health" || c.Interval != 10*time.Second || c.PageEnabled || c.ExpectBody != "ok" {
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
	gs.FailThreshold = 1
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

// The built-in default is an HTTP check run by Caddy; layer 4 hosts that follow it get
// TCP (TCP transport) or no check (UDP). Explicit host settings are left alone.
func TestDefaultModes(t *testing.T) {
	gs := models.DefaultHealthSettings()
	if gs.Mode != models.HealthHTTP || (models.HealthSettings{}).Normalized().Mode != models.HealthHTTP {
		t.Fatalf("default mode %q", gs.Mode)
	}
	web := &models.Host{Enabled: true, Type: "reverse_proxy", DestScheme: "http", DestHost: "10.0.0.5", DestPort: "8080"}
	if c := Effective(web, gs); c.Mode != models.HealthHTTP || !c.ByCaddy {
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
	udp.Health.Mode = models.HealthPing // an explicit choice wins
	if c := Effective(udp, gs); c.Mode != models.HealthPing {
		t.Errorf("explicit ping on udp host: %+v", c)
	}
	gs.Mode = models.HealthOff
	if c := Effective(tcp, gs); c.Mode != models.HealthOff {
		t.Errorf("global off should stay off for l4: %+v", c)
	}
}
