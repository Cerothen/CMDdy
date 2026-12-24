package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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

// The CMDdy page and the dashboard widget read the same statistics, and take their looks
// from OPNsense's theme only.
func TestOPNsenseStats(t *testing.T) {
	const gui = "gui/usr/local/opnsense/"
	view, widget := gui+"mvc/app/views/OPNsense/CMDdy/index.volt", gui+"www/js/widgets/CMDdy.js"
	for file, wants := range map[string][]string{
		"actions_cmddy.conf":            {"[stats]", "scripts/cmddy/stats.php", "type:script_output"},
		gui + "scripts/cmddy/api.inc":   {"/var/db/cmddy/opnsense-stats.key"},
		gui + "scripts/cmddy/stats.php": {"api.inc", "/api/stats"},
		view:                            {"/api/cmddy/stats/dashboard", "theme_file_or_default(", "updateServiceControlUI('cmddy')", "tile-caddy", "tile-hosts", "tile-bans"},
		widget:                          {"extends BaseTableWidget", "/api/cmddy/stats/dashboard", "health.down", "caddy.hosts_total", "traffic.bytes_total", "threats.active_bans", "this.tickTimeout = 60;"},
		gui + "www/js/widgets/Metadata/CMDdy.xml": {"<filename>CMDdy.js</filename>", "<endpoint>/api/cmddy/stats/dashboard</endpoint>"},
	} {
		s := readOPN(t, file)
		for _, want := range wants {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %q", file, want)
			}
		}
	}
	colour := regexp.MustCompile(`#[0-9a-fA-F]{6}\b|rgba?\(|(?:^|[\s;"])(?:color|background(?:-color)?)\s*:`)
	for _, file := range []string{view, widget} {
		if m := colour.FindString(readOPN(t, file)); m != "" {
			t.Errorf("%s: sets its own colour (%q)", file, m)
		}
	}
	// Every text the widget shows needs an entry in its metadata.
	meta := readOPN(t, gui+"www/js/widgets/Metadata/CMDdy.xml")
	for _, m := range regexp.MustCompile(`(?:\bt|this\.translations)\.([a-z]+)`).FindAllStringSubmatch(readOPN(t, widget), -1) {
		if !strings.Contains(meta, "<"+m[1]+">") {
			t.Errorf("CMDdy.xml: no text for %q", m[1])
		}
	}
}

// The port switch must be undoable, must not run on upgrades, and its parts must agree on
// the files they share.
func TestOPNsenseWebPorts(t *testing.T) {
	const scripts = "gui/usr/local/opnsense/scripts/cmddy/"
	sw := readOPN(t, scripts+"webports.php")
	for _, want := range []string{"'/webports.json'", "'/opnsense.json'", "X-CMDdy-OPNsense: gui", "restore($snap)",
		`extforward.forwarder = ( "127.0.0.1" => "trust" )`, "cmddy opnsense-check", "check_cmddy(true)", "caddy_problem"} {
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
		"gui/usr/local/opnsense/mvc/app/controllers/OPNsense/CMDdy/Api/WebportsController.php": {"'page-all'", "'user-config-readonly'", "function setActionHook()", "isPost()"},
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

// OPNsense's Rules page groups rules by the first of six priority digits. It knows 0 and 2 to 5,
// and any other digit stops the page from loading. An upgrade has to load the new rules.
func TestOPNsenseRulePriority(t *testing.T) {
	prios := regexp.MustCompile(`registerFilterRule\((\w+)`).FindAllStringSubmatch(readOPN(t, "gui/usr/local/etc/inc/plugins.inc.d/cmddy.inc"), -1)
	if len(prios) == 0 {
		t.Fatal("no firewall rules found")
	}
	for _, m := range prios {
		if n, err := strconv.Atoi(m[1]); err != nil || n < 1 || n > 99999 {
			t.Errorf("rule priority %s is outside 1 to 99999", m[1])
		}
	}
	if !strings.Contains(readOPN(t, "post-install"), "rc.filter_configure") {
		t.Error("post-install must reload the firewall rules")
	}
}

// OPNsense 25.7 lacks some helpers of later versions: using one ends in "Unexpected error,
// check log for details".
func TestOPNsense257(t *testing.T) {
	const gui = "gui/usr/local/opnsense/"
	for _, file := range []string{gui + "scripts/cmddy/webports.php", gui + "mvc/app/controllers/OPNsense/CMDdy/Api/WebportsController.php",
		"gui/usr/local/etc/inc/plugins.inc.d/cmddy.inc"} {
		s := readOPN(t, file)
		for _, newer := range []string{"mwexecfm(", "throwReadOnly(", "throwNotFullAdmin(", "$internalSaveRequiresAdmin"} {
			if strings.Contains(s, newer) {
				t.Errorf("%s: %s is not in OPNsense 25.7", file, newer)
			}
		}
	}
}

// A web GUI that is on neither 80 nor 443 is not asked to move.
func TestOPNsenseWebGUIStays(t *testing.T) {
	const gui = "gui/usr/local/opnsense/"
	if s := readOPN(t, gui+"scripts/cmddy/webports.php"); !strings.Contains(s, "$move ? (string)$mdl->gui_port : gui_settings()['port']") {
		t.Error("webports.php: the port must stay when the web GUI is on neither 80 nor 443")
	}
	if s := readOPN(t, gui+"mvc/app/views/OPNsense/CMDdy/index.volt"); !strings.Contains(s, `$('[id="row_webports.gui_port"]').toggle(!!data.move_gui)`) {
		t.Error("index.volt: the port field must hide when the web GUI does not need to move")
	}
}

// A script that starts CMDdy must get its output and its lock back, or the port switch
// never ends.
func TestOPNsenseSwitchEnds(t *testing.T) {
	if s := readOPN(t, "rc.d-cmddy"); !strings.Contains(s, "/usr/sbin/daemon -f ") {
		t.Error("rc.d-cmddy: daemon needs -f to let go of the caller's output")
	}
	s := readOPN(t, "gui/usr/local/opnsense/scripts/cmddy/webports.php")
	if strings.Count(s, "fopen(LOCK_FILE, 'ce')") != strings.Count(s, "fopen(LOCK_FILE") {
		t.Error("webports.php: open the lock with \"e\", so started services don't keep it")
	}
}

// VPN networks get the web GUI, but never one the internet side is in.
func TestOPNsenseVPNNetworks(t *testing.T) {
	const gui = "gui/usr/local/opnsense/"
	for file, wants := range map[string][]string{
		gui + "scripts/cmddy/webports.php":                            {"WebPorts::isPrivateNetwork($network) && !$inside", "count(vpn_networks($state)) !== count($state['vpn_networks'])"},
		gui + "mvc/app/models/OPNsense/CMDdy/WebPorts.php":            {"'100.64.0.0/10'", "!self::isPrivateNetwork($network)"},
		gui + "mvc/app/models/OPNsense/CMDdy/WebPorts.xml":            {`<vpn_networks type="NetworkField">`, "<WildcardEnabled>N</WildcardEnabled>"},
		gui + "mvc/app/controllers/OPNsense/CMDdy/forms/webports.xml": {"<id>webports.vpn_networks</id>"},
	} {
		s := readOPN(t, file)
		for _, want := range wants {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %q", file, want)
			}
		}
	}
}

// Showing the web GUI on 80 and 443 is a choice, and its scheme comes from OPNsense.
func TestOPNsenseForwardGUI(t *testing.T) {
	const gui = "gui/usr/local/opnsense/"
	for file, wants := range map[string][]string{
		gui + "scripts/cmddy/webports.php":                            {"foreach (shows_gui($state) ? $state['lan_interfaces'] : [] as", "'gui_scheme' => gui_scheme()", "$state['show_gui'] ?? true", "'allow_self' => shows_gui($state) && !empty($state['vpn_lan'])"},
		gui + "mvc/app/models/OPNsense/CMDdy/WebPorts.xml":            {`<show_gui type="BooleanField">`, "<vpn_lan type=\"BooleanField\">\n            <Default>0</Default>"},
		gui + "mvc/app/controllers/OPNsense/CMDdy/forms/webports.xml": {"<id>webports.show_gui</id>"},
		gui + "mvc/app/views/OPNsense/CMDdy/index.volt":               {"webports.gui_scheme"},
	} {
		s := readOPN(t, file)
		for _, want := range wants {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %q", file, want)
			}
		}
	}
}

// Local DNS: the page adds a service only when an administrator asks, with a key that opens
// host records only, and package removal takes the OPNsense user away.
func TestOPNsenseLocalDNS(t *testing.T) {
	const gui = "gui/usr/local/opnsense/"
	for file, wants := range map[string][]string{
		"actions_cmddy.conf":               {"[localdns]", "[localdns_add]", "[localdns_status]"},
		"pre-deinstall":                    {"localdns.php remove"},
		gui + "scripts/cmddy/localdns.php": {"DNS_PRIVILEGE = 'page-cmddy-localdns'", "DNS_USER = 'cmddy-dns'"},
		gui + "scripts/cmddy/webports.php": {"cmddy localdns refresh", "tailscale_networks()"},
		gui + "mvc/app/controllers/OPNsense/CMDdy/Api/LocaldnsController.php": {"'page-all'", "'user-config-readonly'", "isPost()"},
		gui + "mvc/app/views/OPNsense/CMDdy/index.volt":                       {"/api/cmddy/localdns/add/", "fillTailscale()", "#/dns/localdns", "needCaddy(data)", "#/settings/caddy", "#/build"},
	} {
		s := readOPN(t, file)
		for _, want := range wants {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %q", file, want)
			}
		}
	}
	_, priv, ok := strings.Cut(readOPN(t, gui+"mvc/app/models/OPNsense/CMDdy/ACL/ACL.xml"), "<page-cmddy-localdns>")
	if !ok || strings.Contains(priv, "settings/*") || strings.Contains(priv, "service/*") || strings.Contains(priv, "<pattern>ui/") {
		t.Errorf("the API key's privilege must name single endpoints:\n%s", priv)
	}
	if s := readOPN(t, "post-install"); strings.Contains(s, "localdns.php") {
		t.Error("post-install must not create the OPNsense user")
	}
	// Alert boxes have too little contrast in several themes, OPNsense's own included.
	if s := readOPN(t, gui+"mvc/app/views/OPNsense/CMDdy/index.volt"); strings.Contains(s, "alert-") {
		t.Error("index.volt: show messages with note(), not in alert boxes")
	}
}
