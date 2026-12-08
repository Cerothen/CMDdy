package caddyfile

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

func TestUseErrorPagesOnlyConvertsCustomisedCodes(t *testing.T) {
	site := "\trespond @cmddy_ip_blocked \"Forbidden\" 403\n\t\trespond \"Unauthorized\" 401\n\trespond \"hi\" 200\n\trespond @x \"Not Found\" 404\n\trespond  \"Forbidden\" 403"
	out := useErrorPages(site, []models.ErrorPage{{Code: "403", Mode: "page"}, {Code: "404", Mode: "html"}})
	want := "\terror @cmddy_ip_blocked \"Forbidden\" 403\n\t\trespond \"Unauthorized\" 401\n\trespond \"hi\" 200\n\terror @x \"Not Found\" 404\n\terror \"Forbidden\" 403"
	if out != want {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
	if useErrorPages(site, nil) != site {
		t.Error("no pages must leave the site alone")
	}
}

func errorPagesFixture() []models.ErrorPage {
	return []models.ErrorPage{
		{Code: "unknown", Title: "Nobody home at {{host}}"},
		{Code: "401", Mode: "redirect", RedirectURL: "https://login.example.com/"},
		{Code: "403", Mode: "page", Title: "Blocked", Message: "Your address {{client_ip}} can't open {{path}}."},
		{Code: "404", Mode: "html", HTML: "<!doctype html>\n<style>body { margin: 0 }</style>\n<h1>{{status}} {{status_text}}</h1>\n<p>[% readFile \"/etc/passwd\" %] {{uri}}</p>"},
		{Code: "429", Mode: "page"},
		{Code: "502", Mode: "page"},
	}
}

func TestErrorPagesInSites(t *testing.T) {
	gen, _ := accessMatrixDB(t, models.GlobalSettings{UnknownHostAction: "page"})
	if err := gen.db.SaveErrorPages(errorPagesFixture()); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`error @cmddy_ip_blocked "Forbidden" 403`,
		"@cmddy_page_403 expression `{err.status_code} == 403`",
		"handle @cmddy_page_401 {\n",
		"redir https://login.example.com/ 302",
		"between [% %]",
		"[% .ClientIP | html %]",
		"[% .Req.URL.Path | html %]",
		"<h1>404 Not Found</h1>",
		"</html>` 429",
		"@cmddy_page_502 expression `{err.status_code} == 502`",
		"Nobody home at [% .Req.Host | html %]", // unknown hosts page title
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The admin's HTML can't run template actions of its own.
	if strings.Contains(out, `[% readFile`) {
		t.Error("template action from the page text reached Caddy")
	}
	if strings.Contains(out, `respond @cmddy_ip_blocked "Forbidden" 403`) {
		t.Error("403 refusal not turned into an error")
	}
}

func TestErrorPagesCaddyValidate(t *testing.T) {
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	gen, tmp := accessMatrixDB(t, models.GlobalSettings{UnknownHostAction: "page"})
	if err := gen.db.SaveErrorPages(errorPagesFixture()); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", filepath.Join(tmp, "Caddyfile"), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejects it: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
	}
}
