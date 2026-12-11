package caddyfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

func TestUseErrorPagesOnlyConvertsCustomisedCodes(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	gen, _ := accessMatrixDB(t, models.GlobalSettings{UnknownHostAction: "page"})
	if err := gen.db.SaveErrorPages(errorPagesFixture()); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy rejects it: %v\n%s\n--- Caddyfile ---\n%s", err, res, out)
	}
}

// On-disk Custom HTML pages are served from files (created from the page when missing,
// never overwritten), for status pages and for unknown hosts.
func TestErrorPagesOnDisk(t *testing.T) {
	t.Parallel()
	gen, _ := accessMatrixDB(t, models.GlobalSettings{UnknownHostAction: "html", UnknownHostHTML: "<p>No {{host}}</p>"})
	dir := gen.ErrorPageDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	edited := filepath.Join(dir, "403.html")
	if err := os.WriteFile(edited, []byte("edited on disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	pages := []models.ErrorPage{{Code: "403", Mode: "html", HTML: "<p>{{path}}</p>"}, {Code: "404", Mode: "html", HTML: "<p>Lost {{path}}</p>"}, {Code: "429", Mode: "page"}}
	if err := gen.db.SaveErrorPagesStorage(models.ErrorPageStorageDisk, pages); err != nil {
		t.Fatal(err)
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"root * " + quoteIfNeeded(dir),
		"rewrite * /403.html",
		"rewrite * /404.html",
		"rewrite * /unknown.html",
		"status 404",
		"status 403",
		"</html>` 429", // the built-in page stays in the Caddyfile
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "Lost [%") {
		t.Error("on-disk page written into the Caddyfile")
	}
	if b, _ := os.ReadFile(edited); string(b) != "edited on disk" {
		t.Errorf("existing file overwritten: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "404.html")); string(b) != "<p>Lost [% .Req.URL.Path | html %]</p>" {
		t.Errorf("new file %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "unknown.html")); !strings.Contains(string(b), "No [% .Req.Host | html %]") {
		t.Errorf("unknown hosts file %q", b)
	}
	// Back in the Caddyfile: the stored HTML is used again.
	if err := gen.db.SaveErrorPagesStorage(models.ErrorPageStorageCaddyfile, nil); err != nil {
		t.Fatal(err)
	}
	if out, _ = gen.Render(); strings.Contains(out, "rewrite * /404.html") || !strings.Contains(out, "Lost [% .Req.URL.Path | html %]") {
		t.Error("Caddyfile storage still serves the file")
	}
}

func TestCheckErrorPagePath(t *testing.T) {
	t.Parallel()
	gen, _ := accessMatrixDB(t, models.GlobalSettings{})
	data := filepath.Dir(gen.ErrorPageDir())
	for _, ok := range []string{"", filepath.Join(gen.ErrorPageDir(), "403.html"), "/var/www/errors/403.htm", `C:\errors\404.html`} {
		if err := gen.CheckErrorPagePath(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"errors/403.html", "/var/www/errors/403.txt", "/var/www/{http.request.host}.html", "/var/www/../etc/x.html",
		"/var/www/my page.html", filepath.Join(data, "x.html"), filepath.Join(gen.ErrorPageDir(), "sub", "x.html")} {
		if err := gen.CheckErrorPagePath(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
