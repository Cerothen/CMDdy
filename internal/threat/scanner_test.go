package threat

import (
	"fmt"
	"os"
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
	ts.Scanner.ProbePaths, ts.Scanner.MissingPHP = "", false // only count missing paths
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

// agentLine is logLine with a user agent.
func agentLine(ip, host, uri string, status int, agent string) string {
	return strings.Replace(logLine(ip, host, uri, status), `"uri":`, fmt.Sprintf(`"headers":{"User-Agent":[%q]},"uri":`, agent), 1)
}

func TestScannerMissingPHPCountsAsProbe(t *testing.T) {
	for _, on := range []bool{true, false} {
		ts := models.DefaultThreatSettings()
		ts.Scanner.MissingPHP = on
		e, db, _, _ := setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"})
		for i := 0; i < 5; i++ { // pages that exist never count
			e.HandleLogLine(logLine("203.0.113.50", "app.example.com", fmt.Sprintf("/page%d.php", i), 200))
		}
		for _, p := range []string{"/1.php", "/wp-login.PHP?x=1", "/about.php"} {
			e.HandleLogLine(logLine("203.0.113.51", "app.example.com", p, 404))
		}
		bans, _ := db.ActiveBans()
		if on && (len(bans) != 1 || bans[0].IP != "203.0.113.51") || !on && len(bans) != 0 {
			t.Errorf("missing_php %v: bans = %+v", on, bans)
		}
	}
}

func TestScannerBansKnownAgents(t *testing.T) {
	const modat = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 ModatScanner/1.2 (+https://modat.io)"
	e, db, _, _ := setup(t, models.DefaultThreatSettings(), models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"})
	for _, ua := range browserAgents {
		e.HandleLogLine(agentLine("203.0.113.60", "app.example.com", "/", 200, ua))
	}
	e.HandleLogLine(agentLine("203.0.113.60", "app.example.com", "/", 200, "curl/8.5.0"))
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("normal clients banned: %+v", bans)
	}
	e.HandleLogLine(agentLine("203.0.113.61", "app.example.com", "/", 200, modat))
	bans, _ := db.ActiveBans()
	if len(bans) != 1 || bans[0].IP != "203.0.113.61" || !strings.Contains(bans[0].Reason, "ModatScanner") {
		t.Fatalf("bans = %+v", bans)
	}

	ts := models.DefaultThreatSettings()
	ts.Scanner.BanAgents = false
	e, db, _, _ = setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"})
	e.HandleLogLine(agentLine("203.0.113.61", "app.example.com", "/", 200, modat))
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("agent check off but banned: %+v", bans)
	}
}

func TestDefaultScannerAgentsSpareBrowsers(t *testing.T) {
	for _, a := range AgentList(models.DefaultScannerAgents) {
		if MatchesBrowser(a) {
			t.Errorf("%q matches a normal browser", a)
		}
	}
	for _, a := range []string{"*", "mozilla", "Chrome/", "Mozilla*Safari"} {
		if !MatchesBrowser(a) {
			t.Errorf("%q not recognised as matching normal browsers", a)
		}
	}
}

func TestScannerGroupsAddresses(t *testing.T) {
	probe := func(e *Engine, ips ...string) {
		for _, ip := range ips {
			e.HandleLogLine(logLine(ip, "app.example.com", "/.env", 404))
		}
	}
	host := models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"}
	e, db, _, _ := setup(t, models.DefaultThreatSettings(), host)
	probe(e, "203.0.113.1", "203.0.113.2", "198.51.100.1")
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned too early: %+v", bans)
	}
	// The third and every later address of the network that probes is banned, by address.
	probe(e, "203.0.113.3", "203.0.113.4")
	got := map[string]bool{}
	bans, _ := db.ActiveBans()
	for _, b := range bans {
		got[b.IP] = true
		if !strings.Contains(b.Reason, "203.0.113.0/24") {
			t.Errorf("reason = %q", b.Reason)
		}
	}
	if len(got) != 2 || !got["203.0.113.3"] || !got["203.0.113.4"] {
		t.Fatalf("bans = %+v", bans)
	}
	// Lifting a ban forgets the network's count, so one more request doesn't ban again.
	if _, err := e.Unban("203.0.113.3", -1, "test"); err != nil {
		t.Fatal(err)
	}
	probe(e, "203.0.113.3")
	if bans, _ := db.ActiveBans(); len(bans) != 1 {
		t.Fatalf("banned again after one request: %+v", bans)
	}

	ts := models.DefaultThreatSettings()
	ts.Scanner.GroupPrefix = 0
	e, db, _, _ = setup(t, ts, host)
	probe(e, "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4")
	if bans, _ := db.ActiveBans(); len(bans) != 0 {
		t.Fatalf("grouping off but banned: %+v", bans)
	}
}

func TestScannerPolicyGroup(t *testing.T) {
	for _, c := range []struct {
		prefix   int
		ip, want string
	}{
		{0, "203.0.113.9", "203.0.113.9"},
		{24, "203.0.113.9", "203.0.113.0/24"},
		{8, "203.0.113.9", "203.0.0.0/8"},
		{32, "203.0.113.9", "203.0.113.9"},
		{24, "2001:db8:1:2:3::4", "2001:db8:1:2::/64"},
		{0, "2001:db8::1", "2001:db8::1"},
		{24, "not an address", "not an address"},
	} {
		if got := (models.ScannerPolicy{GroupPrefix: c.prefix}).Group(c.ip); got != c.want {
			t.Errorf("/%d %s = %s, want %s", c.prefix, c.ip, got, c.want)
		}
	}
}

// An app that asks for many missing things while it works normally is not a scanner.
func TestScannerSparesActiveVisitors(t *testing.T) {
	for _, on := range []bool{true, false} {
		ts := models.DefaultThreatSettings()
		ts.Scanner.SpareActive, ts.Scanner.NotFound = on, 10
		e, db, _, _ := setup(t, ts, models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy"})
		for i := 0; i < models.ActiveRequests; i++ {
			e.HandleLogLine(logLine("203.0.113.70", "app.example.com", "/", 200))
		}
		for i := 0; i < 15; i++ {
			e.HandleLogLine(logLine("203.0.113.70", "app.example.com", fmt.Sprintf("/state/%d", i), 404))
		}
		bans, _ := db.ActiveBans()
		if want := map[bool]int{true: 0, false: 1}[on]; len(bans) != want {
			t.Fatalf("spare_active %v: bans = %+v", on, bans)
		}
		if !on {
			continue
		}
		// Probes still count, and so do the missing paths of a client without enough requests.
		for i := 0; i < 3; i++ {
			e.HandleLogLine(logLine("203.0.113.70", "app.example.com", "/.env", 404))
		}
		for i := 0; i < 10; i++ {
			e.HandleLogLine(logLine("198.51.100.70", "app.example.com", fmt.Sprintf("/x%d", i), 404))
		}
		if bans, _ := db.ActiveBans(); len(bans) != 2 {
			t.Fatalf("bans = %+v", bans)
		}
	}
}

// Off: the host's requests are not looked at. Monitor: they count, but the host blocks nobody.
func TestFail2BanModeOffAndMonitor(t *testing.T) {
	for _, c := range []struct {
		mode string
		want int
	}{{"off", 0}, {"monitor", 2}, {"on", 2}} {
		e, db, id, dir := setup(t, models.DefaultThreatSettings(), models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Fail2BanMode: c.mode})
		for i := 0; i < 3; i++ {
			e.HandleLogLine(logLine("203.0.113.80", "app.example.com", "/.env", 404))
		}
		for i := 0; i < 5; i++ {
			e.HandleLogLine(logLine("198.51.100.80", "app.example.com", "/login", 401))
		}
		if bans, _ := db.ActiveBans(); len(bans) != c.want {
			t.Errorf("%s: bans = %+v", c.mode, bans)
		}
		if _, err := os.Stat(BanFile(dir, id)); (err == nil) != (c.mode == "on") {
			t.Errorf("%s: ban file: %v", c.mode, err)
		}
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
