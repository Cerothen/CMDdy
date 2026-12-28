package caddyfile

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

var (
	testSnipDefRe    = regexp.MustCompile(`(?ms)^\((cmddy_(?:page_503|maint_page|maint_page_bypass|down_page|geoip|error_pages|error_pages_cs|waf|fail2ban|fail2ban_wl|fail2ban_ranges|crowdsec|crowdsec_wl|appsec|appsec_wl|h\d+_rules))\) \{\n(.*?)^\}\n`)
	testSnipImportRe = regexp.MustCompile(`(?m)^([ \t]*)import (cmddy_(?:page_503|maint_page|maint_page_bypass|down_page|geoip|error_pages|error_pages_cs|waf|fail2ban|fail2ban_wl|fail2ban_ranges|crowdsec|crowdsec_wl|appsec|appsec_wl|h\d+_rules))((?: \S+)*)$`)
)

// expandSnippets splices CMDdy's shared snippets back into the sites the way Caddy's
// import does, so tests can look at a site block as if it were written inline.
func expandSnippets(s string) string {
	defs := map[string]string{}
	s = testSnipDefRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := testSnipDefRe.FindStringSubmatch(m)
		defs[sm[1]] = sm[2]
		return ""
	})
	for range 3 { // snippets import other snippets
		s = testSnipImportRe.ReplaceAllStringFunc(s, func(m string) string {
			sm := testSnipImportRe.FindStringSubmatch(m)
			body, ok := defs[sm[2]]
			if !ok {
				return m
			}
			args := strings.Fields(sm[3])
			for k := range args {
				args[k] = strings.Trim(args[k], "`\"")
				body = strings.ReplaceAll(body, fmt.Sprintf("{args[%d:]}", k), strings.Join(args[k:], " "))
			}
			for k, a := range args {
				body = strings.ReplaceAll(body, fmt.Sprintf("{args[%d]}", k), a)
			}
			var out []string
			for _, l := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
				out = append(out, sm[1]+strings.TrimPrefix(l, "\t"))
			}
			return strings.Join(out, "\n")
		})
	}
	return s
}

func TestSnippetSafe(t *testing.T) {
	for s, want := range map[string]bool{"respond hi": true, "body { margin: 0 }": true, `a \{ b`: false, `a \} b`: false, "{args[0]}": false} {
		if got := snippetSafe(s); got != want {
			t.Errorf("snippetSafe(%q) = %v, want %v", s, got, want)
		}
	}
}

// Every host with the same firewall and maintenance page imports one definition of each.
func snippetScenario(t *testing.T) (*Generator, []models.Host) {
	db, gen, _ := buildScenario(t)
	if err := db.SaveWAFSettings(models.WAFSettings{Mode: "detect", Paranoia: 1, AnomalyThreshold: 5}); err != nil {
		t.Fatal(err)
	}
	hosts, _ := db.ListHosts()
	var web []models.Host
	for _, h := range hosts {
		if h.Type == "l4" {
			continue
		}
		web = append(web, h)
	}
	if len(web) > 0 { // one host with addresses that skip its maintenance page
		if err := db.SetHostMaintenance(web[0].ID, models.HostMaintenance{Bypass: "10.0.0.0/8\n192.168.1.5"}); err != nil {
			t.Fatal(err)
		}
		web[0].Maintenance.Bypass = "10.0.0.0/8\n192.168.1.5"
	}
	gen.SetFeatures(func() (Features, bool) { return Features{WAF: true, DNS: map[string]bool{}}, true })
	return gen, web
}

func TestSharedSnippetsDefinedOnce(t *testing.T) {
	gen, hosts := snippetScenario(t)
	if len(hosts) < 2 {
		t.Fatal("scenario needs two web hosts")
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{snipWAF, snipPage503} {
		if n := strings.Count(out, "("+name+") {"); n != 1 {
			t.Errorf("%s defined %d times", name, n)
		}
		if strings.Index(out, "("+name+") {") > strings.Index(out, "import "+name+" ") {
			t.Errorf("%s imported before it is defined", name)
		}
	}
	if n := strings.Count(out, "import "+snipWAF+" DetectionOnly 1 5 "); n < 2 {
		t.Errorf("waf imported %d times, want at least 2:\n%s", n, out)
	}
	full := expandSnippets(out)
	for _, h := range hosts {
		if !strings.Contains(out, fmt.Sprintf("import %s DetectionOnly 1 5 %d\n", snipWAF, h.ID)) {
			continue // a host type without the firewall
		}
		for _, want := range []string{"SecRuleEngine DetectionOnly", fmt.Sprintf("msg:'%s%d score %%{TX.BLOCKING_INBOUND_ANOMALY_SCORE}'", WAFMarkerPrefix, h.ID),
			"rewrite * /" + models.MaintenanceFile(h.ID), `header Retry-After "600"`} {
			if !strings.Contains(full, want) {
				t.Errorf("host %s: expanded Caddyfile lacks %q", h.Name, want)
			}
		}
	}
	if strings.Contains(full, "{args[") {
		t.Error("an argument placeholder was left after expansion")
	}
}

func TestSharedSnippetsInHostPreview(t *testing.T) {
	gen, hosts := snippetScenario(t)
	all, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	id := int64(0)
	for _, h := range hosts {
		if strings.Contains(all, fmt.Sprintf("import %s DetectionOnly 1 5 %d\n", snipWAF, h.ID)) {
			id = h.ID
			break
		}
	}
	out, err := gen.GenerateHostPreview(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"(" + snipWAF + ") {", "(" + snipPage503 + ") {", "import " + snipWAF + " "} {
		if !strings.Contains(out, want) {
			t.Errorf("preview lacks %q:\n%s", want, out)
		}
	}
}

func TestSharedSnippetsCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	gen, _ := snippetScenario(t)
	p := renderedFile(t, gen)
	if res, err := exec.Command(bin, "adapt", "--config", p, "--adapter", "caddyfile", "--validate").CombinedOutput(); err != nil {
		t.Fatalf("caddy rejects it: %v\n%s", err, res)
	}
}

// The host's rules, copied into each route that inherits them and the host's own handle
// block, are one snippet imported with each copy's matcher suffix.
func TestHostRulesSnippet(t *testing.T) {
	gen, _, hostID, _ := routeAccessScenario(t)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	name := hostRulesSnippet(hostID)
	if n := strings.Count(out, "("+name+") {"); n != 1 {
		t.Fatalf("%s defined %d times:\n%s", name, n, out)
	}
	if !strings.Contains(out, "import "+name+" root\n") {
		t.Errorf("host's own handle block doesn't import its rules:\n%s", out)
	}
	if !strings.Contains(out, "@cmddy_not_lan_{args[0]}") {
		t.Errorf("matcher names in the snippet are not scoped by its argument:\n%s", out)
	}
	if def := out[strings.Index(out, "("+name+") {"):]; strings.Index(def, "\n}\n") > strings.Index(def, "# Host: ") {
		t.Error("the snippet is not defined before the host's block")
	}
}

// Each host's maintenance and backend down page switch is one import line; the bypass
// addresses ride along as arguments.
func TestPageSwitchSnippets(t *testing.T) {
	gen, hosts := snippetScenario(t)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{snipMaintPage, snipMaintPageBypass} {
		if n := strings.Count(out, "("+name+") {"); n != 1 {
			t.Errorf("%s defined %d times:\n%s", name, n, out)
		}
	}
	if strings.Contains(out, "@cmddy_maintenance {") {
		t.Error("a maintenance matcher is still written inline")
	}
	first := fmt.Sprintf("@cmddy_maintenance %s %s 10.0.0.0/8 192.168.1.5\n",
		quoteIfNeeded(nativePath(models.MaintenanceDir(gen.DataDir()))), models.MaintenanceFile(hosts[0].ID))
	if !strings.Contains(out, "import "+snipMaintPageBypass+" "+first) {
		t.Errorf("bypass host doesn't import %s with its addresses:\n%s", snipMaintPageBypass, out)
	}
	full := expandSnippets(out)
	for _, want := range []string{"not remote_ip 10.0.0.0/8 192.168.1.5", "log_append @cmddy_maintenance cmddy_event maintenance"} {
		if !strings.Contains(full, want) {
			t.Errorf("expanded Caddyfile lacks %q", want)
		}
	}
	if strings.Contains(full, "{args[") {
		t.Error("an argument placeholder was left after expansion")
	}
}

// In a copy of the host's rules the page switch matcher gets the copy's suffix.
func TestPageSwitchScoped(t *testing.T) {
	if got := scoped(importPageSwitch(snipMaintPage, "@cmddy_maintenance", "d", "f.html", nil), "r3", false); got != "import "+snipMaintPage+" @cmddy_maintenance_r3 d f.html" {
		t.Errorf("scoped import = %q", got)
	}
}

// Each host's GeoIP filter is one import line; the shared definition holds the global
// response, turned into an error when that code has a custom page.
func TestGeoIPSnippet(t *testing.T) {
	gen, _ := accessMatrixDB(t, models.GlobalSettings{GeoIPMode: "blacklist", GeoIPCountries: "CN,RU"})
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "("+snipGeoIP+") {"); n != 1 {
		t.Fatalf("%s defined %d times:\n%s", snipGeoIP, n, out)
	}
	if !regexp.MustCompile(`(?m)^\s*import ` + snipGeoIP + ` @cmddy_geoblock \S+ deny_countries CN RU$`).MatchString(out) {
		t.Errorf("no one-line GeoIP import:\n%s", out)
	}
	if strings.Contains(out, "@cmddy_geoblock {") {
		t.Error("a GeoIP matcher is still written inline")
	}
	full := expandSnippets(out)
	for _, want := range []string{"deny_countries CN RU\n", "log_append @cmddy_geoblock <cmddy_block geoip", `respond @cmddy_geoblock "Forbidden" 403`} {
		if !strings.Contains(full, want) {
			t.Errorf("expanded Caddyfile lacks %q", want)
		}
	}
	if got := useErrorPages(`	respond {args[0]} "Forbidden" 403`, []models.ErrorPage{{Code: "403"}}); got != `	error {args[0]} "Forbidden" 403` {
		t.Errorf("snippet refusal not turned into an error: %q", got)
	}
}
