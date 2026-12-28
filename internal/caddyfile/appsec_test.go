package caddyfile

import (
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// AppSec: the global options, the per-host choice, what is left out without its settings
// or module, and unknown hostnames.
func TestAppSec(t *testing.T) {
	gen, _ := buildSecurityScenario(t)
	set := func(edit func(*models.GlobalSettings)) string {
		t.Helper()
		gs, err := gen.db.GetGlobalSettings()
		if err != nil {
			t.Fatal(err)
		}
		edit(gs)
		if err := gen.db.SaveGlobalSettings(gs); err != nil {
			t.Fatal(err)
		}
		out, err := gen.Render()
		if err != nil {
			t.Fatal(err)
		}
		return ExpandSnippets(out)
	}
	const use = "@cmddy_appsec not remote_ip 198.51.100.0/24\n\t\tlog_append @cmddy_appsec cmddy_appsec {http.vars.crowdsec.module}\n\t\tappsec @cmddy_appsec\n"

	if out := set(func(*models.GlobalSettings) {}); strings.Contains(out, "appsec") {
		t.Fatalf("AppSec must be off by default:\n%s", out)
	}
	// On without a URL: skipped with a note.
	out := set(func(gs *models.GlobalSettings) { gs.AppSecAllHosts = true })
	if strings.Contains(out, "appsec_url") || strings.Contains(out, "\tappsec @") || !strings.Contains(out, "# WARNING: AppSec enabled but its URL") {
		t.Fatalf("no URL:\n%s", out)
	}
	// Every HTTP host and the wildcard's unknown names; fail closed by default.
	out = set(func(gs *models.GlobalSettings) { gs.AppSecURL = "http://127.0.0.1:7422" })
	if n := strings.Count(out, use); n != 3 {
		t.Errorf("AppSec on %d sites, want 3 (two hosts and the wildcard):\n%s", n, out)
	}
	if !strings.Contains(out, "\t\tappsec_url http://127.0.0.1:7422\n\t\tappsec_max_body_bytes 10485760\n\t}") {
		t.Errorf("global options:\n%s", out)
	}
	if b := guardedBlock(t, gen); strings.Index(b, "crowdsec @cmddy_crowdsec") > strings.Index(b, "appsec @cmddy_appsec") {
		t.Error("AppSec must run after the bouncer")
	}
	if out = set(func(gs *models.GlobalSettings) { gs.AppSecFailOpen = true }); !strings.Contains(out, "\t\tappsec_fail_open\n") {
		t.Error("fail open is missing")
	}
	// A host can be the only one, or the exception.
	hosts, err := gen.db.ListHosts()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.Type == "l4" && h.AppSecEnabled {
			t.Error("AppSec on an L4 host")
		}
		if h.Name == "Guarded" {
			h.AppSecMode = "off"
			if err := gen.db.UpdateHost(&h); err != nil {
				t.Fatal(err)
			}
		}
	}
	set(func(*models.GlobalSettings) {})
	if strings.Contains(guardedBlock(t, gen), "appsec") {
		t.Error("a host set to off still uses AppSec")
	}
	// "Connection closed" covers AppSec on a host without the bouncer.
	ts := models.DefaultThreatSettings()
	ts.CrowdSecResponse = "abort"
	if err := gen.db.SaveThreatSettings(ts, false); err != nil {
		t.Fatal(err)
	}
	out = set(func(*models.GlobalSettings) {})
	i := strings.Index(out, "https://c.example.com {")
	if j := strings.Index(out[i:], "\n}\n"); !strings.Contains(out[i:i+j], "abort @cmddy_crowdsec_abort") {
		t.Errorf("no abort for AppSec:\n%s", out[i:i+j])
	}
	// Without the module nothing of it is written.
	f := AllFeatures()
	f.AppSec = false
	gen.SetFeatures(func() (Features, bool) { return f, true })
	out = set(func(*models.GlobalSettings) {})
	if strings.Contains(out, "appsec_url") || strings.Contains(out, "\tappsec\n") || !strings.Contains(out, "# WARNING: CrowdSec AppSec skipped") {
		t.Errorf("without the module:\n%s", out)
	}
	found := false
	for _, m := range gen.MissingPlugins() {
		found = found || m.Feature == "appsec"
	}
	if !found {
		t.Error("the missing module is not reported")
	}
}
