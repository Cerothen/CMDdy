package caddyfile

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/testcaddy"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Global WAF in detect mode, the App host blocking at paranoia 2, and one route that
// turns it off: the Caddyfile carries each scope's own coraza_waf block.
func wafScenario(t *testing.T) (*Generator, string) {
	db, gen, tmp := buildScenario(t)
	if err := db.SaveWAFSettings(models.WAFSettings{Mode: "detect", Paranoia: 1, AnomalyThreshold: 5}); err != nil {
		t.Fatal(err)
	}
	hosts, _ := db.ListHosts()
	for _, h := range hosts {
		if h.Name != "App" {
			continue
		}
		h.WAF = models.WAFSettings{Mode: "block", Paranoia: 2, ExcludeRules: "942100, 920300"}
		if err := db.UpdateHost(&h); err != nil {
			t.Fatal(err)
		}
		for _, e := range []models.WAFExclusion{
			{HostID: h.ID, RuleID: 942100, Path: "/search", Variable: "ARGS:q"},
			{HostID: h.ID, RuleID: 941100, Variable: "REQUEST_COOKIES:session"},
			{HostID: 0, RuleID: 920350, Path: "/healthz"},
			{HostID: h.ID + 1000, RuleID: 932100}, // another host: not on App
		} {
			if err := db.CreateWAFExclusion(&e); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.CreateRoute(&models.Route{HostID: h.ID, PathMatcher: "/upload/*", Type: "reverse_proxy", DestScheme: "http",
			DestHost: "127.0.0.1", DestPort: "9100", SortOrder: 9, WAF: models.WAFSettings{Mode: "off"},
			Access: models.RouteAccess{RateLimit: models.HostRateLimit{Mode: "off"}}}); err != nil {
			t.Fatal(err)
		}
	}
	gen.SetFeatures(func() (Features, bool) {
		return Features{L4: true, GeoIP: true, Fail2Ban: true, CrowdSec: true, RateLimit: true, Security: true, WAF: true}, true
	})
	return gen, tmp
}

func TestWAFRender(t *testing.T) {
	t.Parallel()
	gen, _ := wafScenario(t)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	out = expandSnippets(out)
	for _, w := range []string{"coraza_waf {", "load_owasp_crs", "tx.blocking_paranoia_level=2", "SecRuleEngine On", "SecRuleRemoveById 942100 920300", "SecRuleEngine DetectionOnly",
		`SecRule REQUEST_FILENAME "@beginsWith /search" "id:10001,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:q"`,
		`SecRuleUpdateTargetById 941100 "!REQUEST_COOKIES:session"`,
		`SecRule REQUEST_FILENAME "@beginsWith /healthz" "id:10003,phase:1,pass,nolog,ctl:ruleRemoveById=920350"`,
		"msg:'" + WAFMarkerPrefix} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
	if strings.Contains(out, "932100") {
		t.Error("another host's exclusion was rendered")
	}
	// Path-scoped exclusions must come before the rules are included.
	if a, b := strings.Index(out, "@beginsWith /search"), strings.Index(out, "Include @owasp_crs/*.conf"); a < 0 || a > b {
		t.Error("path exclusion is not before the Core Rule Set")
	}
	i := strings.Index(out, "handle /upload/* {")
	if i < 0 {
		t.Fatalf("no upload route:\n%s", out)
	}
	j := i + strings.Index(out[i:], "\n\t\t}\n")
	if strings.Contains(out[i:j], "coraza_waf") {
		t.Errorf("route with WAF off still filtered:\n%s", out[i:j])
	}
}

func TestWAFMissingPlugin(t *testing.T) {
	t.Parallel()
	gen, _ := wafScenario(t)
	gen.SetFeatures(func() (Features, bool) { return Features{}, true })
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "coraza_waf {") {
		t.Fatal("rendered coraza_waf without the plugin")
	}
	found := false
	for _, m := range gen.MissingPlugins() {
		if m.Feature == "waf" {
			found = true
		}
	}
	if !found {
		t.Fatal("waf not reported missing")
	}
}

func TestWAFCaddyValidate(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_WAF_BIN")
	gen, _ := wafScenario(t)
	gen.SetFeatures(func() (Features, bool) { return Features{WAF: true, DNS: map[string]bool{}}, true })
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejects it: %v\n%s\n%s", err, res, out)
	}
}
