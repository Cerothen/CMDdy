package threat

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// A sweep like the ones seen in the wild: a few normal requests, then .git and .env probes,
// answered 200 by a single-page app that serves index.html for every path.
func TestScannerBansProbesEvenWhenAnswered200(t *testing.T) {
	e, db, _, _ := setup(t, models.DefaultThreatSettings(), models.Host{Name: "SPA", Hostnames: "spa.example.com", Type: "reverse_proxy"})
	for _, p := range []string{"/", "/", "/.git/config", "/"} {
		e.HandleLogLine(logLine("34.162.237.109", "spa.example.com", p, 200))
	}
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned too early: %+v", bans)
	}
	e.HandleLogLine(logLine("34.162.237.109", "spa.example.com", "/.env", 200))
	e.HandleLogLine(logLine("34.162.237.109", "spa.example.com", "/.env.local?x=1", 200))
	bans, _ := db.ActiveBans()
	if len(bans) != 1 || bans[0].IP != "34.162.237.109" || bans[0].HostID != 0 || bans[0].Source != "scanner" || bans[0].ExpiresAt == nil {
		t.Fatalf("bans = %+v", bans)
	}
	if !strings.Contains(bans[0].Reason, "/.env.local") || !strings.Contains(bans[0].Reason, "SPA") {
		t.Errorf("reason = %q", bans[0].Reason)
	}
}

func TestScannerBansPathSweep(t *testing.T) {
	ts := models.DefaultThreatSettings()
	ts.Scanner.ProbePaths = "" // only count missing paths
	ts.Scanner.NotFound = 10
	e, db, _, _ := setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"})
	// The same missing path and browser filler requests don't count.
	for i := 0; i < 20; i++ {
		e.HandleLogLine(logLine("203.0.113.20", "app.example.com", "/missing", 404))
		e.HandleLogLine(logLine("203.0.113.20", "app.example.com", "/favicon.ico", 404))
	}
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned for one path: %+v", bans)
	}
	for i := 0; i < 9; i++ {
		e.HandleLogLine(logLine("203.0.113.20", "app.example.com", fmt.Sprintf("/p%d.php", i), 404))
	}
	if bans, _ := db.ActiveBans(); len(bans) != 1 {
		t.Fatalf("bans = %+v", bans)
	}
}

func TestScannerBansUnknownHosts(t *testing.T) {
	e, db, _, _ := setup(t, models.DefaultThreatSettings(), models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"})
	for _, h := range []string{"198.18.0.1", "198.18.0.1:8443", "admin.example.com", "dev.example.com"} {
		e.HandleLogLine(logLine("203.0.113.30", h, "/", 404))
	}
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned too early: %+v", bans)
	}
	e.HandleLogLine(logLine("203.0.113.30", "198.18.0.1:8080", "/", 0))
	bans, _ := db.ActiveBans()
	if len(bans) != 1 || !strings.Contains(bans[0].Reason, "198.18.0.1:8080") {
		t.Fatalf("bans = %+v", bans)
	}
}

func TestScannerOffAndWhitelist(t *testing.T) {
	ts := models.DefaultThreatSettings()
	ts.IgnoreIPs = "203.0.113.40"
	e, db, _, _ := setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"})
	for i := 0; i < 5; i++ {
		e.HandleLogLine(logLine("203.0.113.40", "app.example.com", "/.env", 404))
		e.HandleLogLine(logLine("192.168.1.9", "app.example.com", "/.env", 404))
	}
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("whitelisted IPs banned: %+v", bans)
	}

	ts = models.DefaultThreatSettings()
	ts.Scanner.Enabled = false
	e, db, _, _ = setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"})
	for i := 0; i < 10; i++ {
		e.HandleLogLine(logLine("203.0.113.41", "app.example.com", "/.env", 404))
		e.HandleLogLine(logLine("203.0.113.41", "nope.example.com", "/", 404))
	}
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("scanner detection off but banned: %+v", bans)
	}
}

func TestDefaultProbePathsSparePlainPaths(t *testing.T) {
	for _, p := range []string{"/", "/user/repo.git/info/refs", "/.github/workflows", "/environment", "/api/info", "/index.php"} {
		if pathMatches(models.DefaultProbePaths, p) {
			t.Errorf("%s counted as a probe", p)
		}
	}
	for _, p := range []string{"/.env", "/api/v1/.env", "/.env.bak", "/.git/config", "/phpinfo.php", "/_profiler/phpinfo", "/.aws/credentials",
		"/.config/gcloud/application_default_credentials.json", "/service-account.json"} {
		if !pathMatches(models.DefaultProbePaths, p) {
			t.Errorf("%s not counted as a probe", p)
		}
	}
}
