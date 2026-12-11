package caddyfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/testcaddy"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func i64(v int64) *int64 { return &v }

// buildScenario creates a database exercising most generator features.
func buildScenario(t *testing.T) (*database.DB, *Generator, string) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	if err := os.WriteFile(filepath.Join(tmp, "team.basicauth"),
		[]byte("# team\nbob $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "allowed.txt"), []byte("192.168.1.0/24\n10.1.2.3 # admin box\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	faID, _ := db.CreateForwardAuth(&models.ForwardAuthProvider{Name: "Authelia", URL: "http://authelia:9091", AuthPath: "/api/verify?rd=https://auth.example.com", TrustHeaders: "Remote-User\nRemote-Groups"})
	inlineGrp, _ := db.CreateBasicAuthGroup(&models.BasicAuthGroup{Name: "Family", SourceType: "inline",
		Users: []models.BasicAuthUser{{Username: "alice", PasswordHash: "$2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG"}}})
	fileGrp, _ := db.CreateBasicAuthGroup(&models.BasicAuthGroup{Name: "Team", SourceType: "file", FileName: "team.basicauth"})

	if err := db.SaveGlobalSettings(&models.GlobalSettings{UnknownHostAction: "html", UnknownHostHTML: "<html>\n<body>No such site</body>\n</html>"}); err != nil {
		t.Fatal(err)
	}

	tc, err := db.GetTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	tc.Resolvers = []string{"1.1.1.1", "[2606:4700:4700::1111]:53"}
	if err := db.SaveTLSConfig(tc); err != nil {
		t.Fatal(err)
	}

	mk := func(h models.Host) int64 {
		h.Enabled = true
		id, err := db.CreateHost(&h)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	app := mk(models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Port80: true, Port443: true,
		DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000", WebSocket: true, ForceHTTPS: true, HSTSEnabled: true,
		TLSProtocols: "tls1.2-tls1.3", ForwardAuthID: &faID, AuthBypassPaths: "/health", LANOnly: true,
		Color: "#ff8800", Notes: "Main app\nOwner: ops", SecurityTag: "prod",
		ProxyHeaders: models.ProxyHeaders{Host: true, XRealIP: true, XForwardedProto: true, Forwarded: true, Custom: "X-Test yes", CustomDown: "-Server"}})
	_, _ = db.CreateRoute(&models.Route{HostID: app, PathMatcher: "/api/*", Type: "reverse_proxy", DestScheme: "https", DestHost: "10.0.0.5", DestPort: "8443",
		ProxyHeaders: models.ProxyHeaders{TLSInsecureSkipVerify: true, XForwardedPref: true}, StripPrefix: "/api", SortOrder: 0})
	_, _ = db.CreateRoute(&models.Route{HostID: app, PathMatcher: "/static/*", Type: "static", RootDir: "C:/My Sites/static", BrowseEnabled: true, SortOrder: 1})
	_, _ = db.CreateRoute(&models.Route{HostID: app, PathMatcher: `^/_matrix/(federation|key)/v[0-9]+/.*$`, PathRegex: true, Type: "reverse_proxy",
		DestHost: "10.0.0.6", DestPort: "8008", RequestLog: models.HostRequestLog{Mode: "off"}, SortOrder: 2})

	mk(models.Host{Name: "Media", Hostnames: "media.example.com", Type: "reverse_proxy", CustomPorts: "8443", ForceHTTPS: true,
		DestHost: "192.168.1.10", DestPort: "8096", TLSMode: "internal", TLSProtocols: "tls1.3",
		BasicAuthGroupID: &inlineGrp, IPMatchType: "remote_ip", IPMatchValues: "203.0.113.0/24, 198.51.100.7", IPMatchNot: true})
	mk(models.Host{Name: "Docs", Hostnames: "docs.example.com", Type: "static", Port443: true, RootDir: "/srv/docs",
		BasicAuthGroupID: &fileGrp, IPMatchType: "remote_ip_list", IPMatchValues: "allowed.txt"})
	mk(models.Host{Name: "Plain", Hostnames: "plain.lan", Type: "custom", Port80: true, TLSMode: "off", CustomConfig: "respond \"hi\" 200"})

	l4a := mk(models.Host{Name: "SNI A", Type: "l4", L4Protocol: "tcp", Port443: false, CustomPorts: "9443",
		L4Matcher: "tls", L4SNI: "a.example.com", DestHost: "10.0.0.1", DestPort: "443", LANOnly: true})
	_, _ = db.CreateRoute(&models.Route{HostID: l4a, Type: "l4", L4Matcher: "ssh", DestHost: "10.0.0.2", DestPort: "22"})
	_, _ = db.CreateRoute(&models.Route{HostID: l4a, Type: "l4", L4Matcher: "regexp", L4RegexPattern: `^\x16\x03`, L4RegexCount: 3, DestHost: "10.0.0.9", DestPort: "1"})
	mk(models.Host{Name: "SNI B", Type: "l4", L4Protocol: "tcp", CustomPorts: "9443", L4Matcher: "tls", L4SNI: "b.example.com", L4ALPN: "h2,http/1.1",
		DestHost: "10.0.0.3", DestPort: "443", L4ProxyProtocol: "v2", IPMatchType: "remote_ip_list", IPMatchValues: "allowed.txt", IPMatchNot: true})
	mk(models.Host{Name: "WG", Type: "l4", L4Protocol: "udp", CustomPorts: "51820", L4Matcher: "wireguard", DestHost: "10.0.0.4", DestPort: "51820"})
	mk(models.Host{Name: "PG", Type: "l4", L4Protocol: "tcp", CustomPorts: "5432", L4Matcher: "postgres", DestHost: "10.0.0.6", DestPort: "5432",
		IPMatchType: "remote_ip", IPMatchValues: "10.0.0.0/8"})
	mk(models.Host{Name: "HTTP over L4", Type: "l4", CustomPorts: "8081", L4Matcher: "http", L4SNI: "x.example.com", DestHost: "10.0.0.7", DestPort: "80"})

	gen := New(db, tmp, "http://localhost:2019")
	return db, gen, tmp
}

func TestScenarioContent(t *testing.T) {
	_, gen, _ := buildScenario(t)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"http://app.example.com {\n\tredir https://{host}{uri} permanent",
		"https://app.example.com {",
		"header Strict-Transport-Security \"max-age=31536000\"",
		"@cmddy_not_lan not remote_ip private_ranges",
		"servers :8443 {",
		"http_redirect",
		"https://media.example.com:8443 {",
		"@cmddy_ip_blocked remote_ip 203.0.113.0/24 198.51.100.7",
		"import basicauth_family_",
		"not remote_ip 192.168.1.0/24 10.1.2.3",
		"http://plain.lan {",
		":9443 {",
		"sni a.example.com",
		"sni b.example.com",
		"udp/:51820 {",
		"proxy udp/10.0.0.4:51820",
		"proxy_protocol v2",
		"# Color: #ff8800",
		"#   Owner: ops",
		"transport http {",
		"header_up X-Forwarded-Prefix /api",
		"</html>` 404",
		"\ttls_resolvers 1.1.1.1 [2606:4700:4700::1111]:53\n",
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
	// Route order: access rules, then /api, then /static, then root handler.
	iLan := strings.Index(out, "@cmddy_not_lan")
	iAPI := strings.Index(out, "handle_path /api/*")
	iStatic := strings.Index(out, "handle /static/*")
	if !(iLan < iAPI && iAPI < iStatic) {
		t.Errorf("unexpected rule order lan=%d api=%d static=%d", iLan, iAPI, iStatic)
	}
}

// TestCaddyValidate adapts and validates the scenario with a real Caddy binary built with caddy-l4.
// Set CADDY_L4_BIN to run it.
func TestCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_L4_BIN")
	_, gen, _ := buildScenario(t)
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if dump := os.Getenv("CADDYFILE_DUMP"); dump != "" {
		_ = os.WriteFile(dump, []byte(out), 0o644)
	}
	cmd := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate")
	res, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("caddy adapt --validate failed: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
	}
	if strings.Contains(string(res), "\"level\":\"warn\"") {
		t.Logf("warnings:\n%s", res)
	}
}
