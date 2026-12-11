package caddyfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// unquoteToken reverses Caddy's lexer for one token (see caddyconfig/caddyfile/lexer.go):
// backtick tokens are literal, double-quoted tokens only unescape \".
func unquoteToken(t string) string {
	if len(t) >= 2 && t[0] == '`' && t[len(t)-1] == '`' {
		return t[1 : len(t)-1]
	}
	if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' {
		return strings.ReplaceAll(t[1:len(t)-1], `\"`, `"`)
	}
	return t
}

// Security: a quoted field value must always stay one token, whatever it contains, so it
// can't add arguments, directives or blocks to the Caddyfile.
func FuzzQuoteIfNeeded(f *testing.F) {
	for _, s := range []string{"", "plain", "a b", "}", "{", "x\n}\nevil {", "a\"b", "a`b", "a`b\"c",
		"a`\\\" } evil.example { respond pwned", "a`b\\", "\\", "\\\"", "#c", "<<EOF", "a\\\\\"b`", "`", "\"", "a\r\nb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
			return
		}
		q := quoteIfNeeded(s)
		toks, heredoc, unclosed := caddyTokens(q + " next")
		if unclosed || heredoc || len(toks) != 2 || toks[1] != "next" {
			t.Fatalf("quoteIfNeeded(%q) = %q lexes as %q (heredoc=%v unclosed=%v)", s, q, toks, heredoc, unclosed)
		}
		if representable(s) && unquoteToken(toks[0]) != s {
			t.Fatalf("quoteIfNeeded(%q) = %q reads back as %q", s, q, unquoteToken(toks[0]))
		}
	})
}

// hostileValues try to close the host's block and add a site of their own.
var hostileValues = []string{
	"x\n}\nevil.example {\n\trespond pwned\n}\nx {",
	"x } evil.example { respond pwned } x {",
	"x\" }\nevil.example {\n\trespond pwned\n}\n\"",
	"x`\\\" } evil.example { respond pwned } {",
	"x\\\n}\nevil.example {",
	"<<EOF\n}\nevil.example {\nEOF",
	"x # }\nevil.example {",
	"import /etc/passwd",
	"x\u00a0}\u00a0evil.example\u00a0{\u00a0respond\u00a0pwned\u00a0}\u00a0{",
	"x\u2028}\u2028respond\u2028pwned\u2028{",
}

// Security: values written straight into the database (skipping the handlers' checks)
// must never put a site, global option or snippet of their own into the Caddyfile.
func TestHostileFieldsStayInsideHost(t *testing.T) {
	fields := map[string]func(*models.Host, string){
		"hostnames":     func(h *models.Host, v string) { h.Hostnames = v },
		"dest host":     func(h *models.Host, v string) { h.DestHost = v },
		"dest port":     func(h *models.Host, v string) { h.DestPort = v },
		"strip prefix":  func(h *models.Host, v string) { h.StripPrefix = v },
		"prepend":       func(h *models.Host, v string) { h.PrependPrefix = v },
		"name":          func(h *models.Host, v string) { h.Name = v },
		"notes":         func(h *models.Host, v string) { h.Notes = v },
		"bypass paths":  func(h *models.Host, v string) { h.AuthBypassPaths = v },
		"ip values":     func(h *models.Host, v string) { h.IPMatchType = "remote_ip"; h.IPMatchValues = v },
		"geo countries": func(h *models.Host, v string) { h.GeoIPMode = "whitelist"; h.GeoIPCountries = v },
		"host header":   func(h *models.Host, v string) { h.ProxyHeaders.HostValue = v },
		"req headers":   func(h *models.Host, v string) { h.ProxyHeaders.Custom = v },
		"resp headers":  func(h *models.Host, v string) { h.ProxyHeaders.CustomDown = v },
		"custom config": func(h *models.Host, v string) { h.CustomConfig = v },
		"color":         func(h *models.Host, v string) { h.Color = v },
		"security tag":  func(h *models.Host, v string) { h.SecurityTag = v },
		"static root":   func(h *models.Host, v string) { h.Type = "static"; h.RootDir = v },
		"tls cert":      func(h *models.Host, v string) { h.TLSMode = "custom"; h.TLSCertFile = v; h.TLSKeyFile = "/k.pem" },
		"fail2ban file": func(h *models.Host, v string) { h.Fail2BanEnabled = true; h.Fail2BanFile = v },
	}
	// 190 cases: copy one migrated database instead of migrating a new one for each.
	tpl := t.TempDir()
	db0, err := database.New(filepath.Join(tpl, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	db0.Close()
	for name, set := range fields {
		for i, v := range hostileValues {
			tmp := t.TempDir()
			if err := os.CopyFS(tmp, os.DirFS(tpl)); err != nil {
				t.Fatal(err)
			}
			db, err := database.New(filepath.Join(tmp, "t.db"))
			if err != nil {
				t.Fatal(err)
			}
			h := models.Host{Name: "App", Hostnames: "app.example.com", Type: "reverse_proxy", Enabled: true,
				Port443: true, DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000"}
			set(&h, v)
			if _, err := db.CreateHost(&h); err != nil {
				db.Close()
				continue // rejected by the database layer
			}
			out, err := New(db, tmp).Render()
			db.Close()
			if err != nil {
				continue // the generator refused to write it: fine
			}
			if site := foreignTopLevel(out); site != "" {
				t.Errorf("%s payload %d: %q reached the top level of the Caddyfile:\n%s", name, i, site, out)
			}
		}
	}
}

// foreignTopLevel returns the first top-level token that names the attacker's site or a
// stray directive, or "".
func foreignTopLevel(content string) string {
	toks, _, _ := caddyTokens(content)
	depth := 0
	for _, t := range toks {
		switch t {
		case "{":
			depth++
		case "}":
			depth--
		default:
			if depth == 0 && (strings.Contains(t, "evil.example") || t == "respond" || t == "import") {
				return t
			}
			if depth < 0 {
				return "}"
			}
		}
	}
	return ""
}

// Security, against real Caddy: hostile values never make Caddy serve the attacker's site.
func TestHostileFieldsCaddyAdapt(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Stock, "CADDY_STOCK_BIN")
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, v := range hostileValues {
		h := models.Host{Name: "App", Hostnames: "app" + string(rune('a'+i)) + ".example.com", Type: "reverse_proxy", Enabled: true,
			Port443: true, DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000", StripPrefix: v, CustomConfig: v}
		if _, err := db.CreateHost(&h); err != nil {
			t.Fatal(err)
		}
	}
	gen := New(db, tmp)
	if _, err := gen.Generate(); err != nil {
		return // refusing to write the hostile hosts is a safe outcome
	}
	out, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile").CombinedOutput()
	if err != nil {
		return // Caddy rejects it: nothing would be served
	}
	if strings.Contains(string(out), "evil.example") || strings.Contains(string(out), "pwned") {
		t.Fatalf("Caddy config contains the injected site:\n%s", out)
	}
}
