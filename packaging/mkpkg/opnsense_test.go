package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readOPN(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "opnsense", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The OPNsense web UI port (10440) must agree everywhere the package states it.
func TestOPNsenseUIPort(t *testing.T) {
	for _, c := range []struct{ file, want string }{
		{"post-install", "--listen :10440"},
		{"monit-cmddy.conf", "port 10440"},
		{"gui/usr/local/opnsense/mvc/app/models/OPNsense/CMDdy/Settings.php", "return 10440;"},
		{"README-opnsense.md", ":10440"},
	} {
		if s := readOPN(t, c.file); !strings.Contains(s, c.want) {
			t.Errorf("%s: missing %q", c.file, c.want)
		}
	}
	if !strings.Contains(pkgMessage, ":10440") || strings.Contains(pkgMessage, "8443") {
		t.Error("pkg message must name port 10440, not 8443")
	}
}

// Install must create every directory the service uses and must not depend on /var/log.
func TestOPNsenseDirectories(t *testing.T) {
	pi := readOPN(t, "post-install")
	for _, d := range []string{"/var/db/cmddy /var/db/cmddy/home", "/var/db/cmddy/log", "/usr/local/etc/cmddy", "/etc/rc.conf.d", "/var/log/cmddy"} {
		if !strings.Contains(pi, d) {
			t.Errorf("post-install does not create %s", d)
		}
	}
	rc := readOPN(t, "rc.d-cmddy")
	if strings.Contains(rc, `logfile="/var/log/`) {
		t.Error("rc script must not hard-code its log under /var/log")
	}
	for _, want := range []string{"${cmddy_datadir}/log", "-S -T ${name}"} {
		if !strings.Contains(rc, want) {
			t.Errorf("rc script: missing log fallback %q", want)
		}
	}
}

// The CMDdy page polls the Statistics API through its own controller for a status dashboard.
func TestOPNsenseStatsDashboard(t *testing.T) {
	ctl := readOPN(t, "gui/usr/local/opnsense/mvc/app/controllers/OPNsense/CMDdy/Api/StatsController.php")
	for _, want := range []string{"scope=global", "Authorization: Bearer", "function dashboardAction", "function tokenAction", "isPost()"} {
		if !strings.Contains(ctl, want) {
			t.Errorf("StatsController.php: missing %q", want)
		}
	}
	view := readOPN(t, "gui/usr/local/opnsense/mvc/app/views/OPNsense/CMDdy/index.volt")
	for _, want := range []string{"/api/cmddy/stats/dashboard", "setInterval(refreshStats", "g.tunnel", "g.health", "g.caddy"} {
		if !strings.Contains(view, want) {
			t.Errorf("index.volt: missing %q", want)
		}
	}
	if s := readOPN(t, "gui/usr/local/opnsense/mvc/app/models/OPNsense/CMDdy/Settings.php"); !strings.Contains(s, "/api/stats") {
		t.Error("Settings.php must use the /api/stats path")
	}
}

// The port switch must be undoable, must not run on upgrades, and its parts must agree on
// the files they share.
func TestOPNsenseWebPorts(t *testing.T) {
	const scripts = "gui/usr/local/opnsense/scripts/cmddy/"
	sw := readOPN(t, scripts+"webports.php")
	for _, want := range []string{"'/webports.json'", "'/opnsense.json'", "X-CMDdy-OPNsense: gui", "restore($snap)",
		`extforward.forwarder = ( "127.0.0.1" => "trust" )`, "cmddy opnsense-check"} {
		if !strings.Contains(sw, want) {
			t.Errorf("webports.php: missing %q", want)
		}
	}
	for file, wants := range map[string][]string{
		"pre-deinstall":      {`-z "${PKG_UPGRADE}"`, "webports.php uninstall"},
		"syshook-start":      {"webports.php boot"},
		"rc.d-cmddy":         {"opnsense.json", "lowports.sh on"},
		"actions_cmddy.conf": {"[webports]", "[webports_status]"},
		"gui/usr/local/etc/inc/plugins.inc.d/cmddy.inc": {"/usr/local/etc/cmddy/webports.json", "function cmddy_firewall(",
			"'quick' => false", "'to' => $interface . 'ip'", "'newwanip'"},
		"gui/usr/local/opnsense/mvc/app/models/OPNsense/CMDdy/WebPorts.xml":                    {"<Default>7443</Default>"},
		"gui/usr/local/opnsense/mvc/app/models/OPNsense/CMDdy/WebPorts.php":                    {"function isUplink("},
		"gui/usr/local/opnsense/mvc/app/controllers/OPNsense/CMDdy/Api/WebportsController.php": {"throwNotFullAdmin", "isPost()"},
		scripts + "lowports.sh": {"mac_portacl", "tcp:443", "udp:443", "reservedhigh=1023"},
	} {
		s := readOPN(t, file)
		for _, want := range wants {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %q", file, want)
			}
		}
	}
}
