package errpages

import (
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestForCaddyEscapesAndBlocksTemplateActions(t *testing.T) {
	p := Normalize(models.ErrorPage{Code: "403", Mode: "html", Title: "<b>No</b> {{host}}",
		HTML: "{{title}} | {{ path }} | {{unknown}} | [% include \"/etc/passwd\" %] | {{status}} {{status_text}}"})
	out := ForCaddy(p, "html")
	for _, want := range []string{"&lt;b&gt;No&lt;/b&gt; [% .Req.Host | html %]", "[% .Req.URL.Path | html %]", "{{unknown}}", "[ % include", "403 Forbidden"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "[% include") {
		t.Error("page text opened a template action")
	}
}

func TestPreviewUsesSamplesAndDefaults(t *testing.T) {
	out := Preview(Normalize(models.ErrorPage{Code: "429", Mode: "page"}), "page")
	for _, want := range []string{"<h1>Too Many Requests</h1>", "<p class=\"code\">429</p>", "app.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "{{") || strings.Contains(out, "[%") {
		t.Error("tokens left in the preview")
	}
	// Unknown hosts answer with 404; their message names the host.
	if u := Preview(Normalize(models.ErrorPage{Code: models.ErrorPageUnknown}), "page"); !strings.Contains(u, "There is no site at app.example.com.") || !strings.Contains(u, ">404<") {
		t.Errorf("unknown hosts page: %s", u)
	}
}

func TestNormalizeDropsUnknownModes(t *testing.T) {
	if p := Normalize(models.ErrorPage{Code: "401", Mode: "bogus"}); p.Mode != "default" || p.Title != "Sign-In Required" {
		t.Errorf("got %+v", p)
	}
}
