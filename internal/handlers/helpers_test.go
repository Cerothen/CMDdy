package handlers

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestTesterMatchers(t *testing.T) {
	globs := []struct {
		p, s string
		want bool
	}{
		{"/api", "/api", true}, {"/api", "/api/x", false}, {"/api/*", "/api/x/y", true},
		{"*.php", "/a/b.php", true}, {"/a/*/c", "/a/b/c", true}, {"/a/*/c", "/a/b/d", false}, {"/x*", "/y", false},
	}
	for _, g := range globs {
		if got := globMatch(g.p, g.s); got != g.want {
			t.Errorf("globMatch(%q, %q) = %v", g.p, g.s, got)
		}
	}
	if ok, p := pathMatches("/ADMIN/x", []string{"/static/*", "/admin/*"}); !ok || p != "/admin/*" {
		t.Errorf("pathMatches case-insensitive: %v %q", ok, p)
	}
	toks := splitTokens("10.0.0.0/8, 192.0.2.1\nprivate_ranges", "  ")
	if len(toks) != 3 {
		t.Fatalf("splitTokens = %v", toks)
	}
	for _, c := range []struct {
		ip   string
		want bool
	}{{"10.1.2.3", true}, {"192.0.2.1", true}, {"192.168.1.1", true}, {"8.8.8.8", false}, {"::1", true}} {
		if ok, _ := ipMatches(net.ParseIP(c.ip), toks); ok != c.want {
			t.Errorf("ipMatches(%s) = %v", c.ip, ok)
		}
	}
	if isPrivate(net.ParseIP("1.1.1.1")) {
		t.Error("1.1.1.1 private")
	}
	f := filepath.Join(t.TempDir(), "bans")
	_ = os.WriteFile(f, []byte("# c\n203.0.113.4\n 2001:db8::1 \n"), 0o600)
	if !fileHasIP(f, net.ParseIP("2001:db8::1")) || fileHasIP(f, net.ParseIP("203.0.113.5")) || fileHasIP(f+"x", net.ParseIP("203.0.113.4")) {
		t.Error("fileHasIP")
	}
}

func TestSmallHelpers(t *testing.T) {
	if maskHash("") != "" || maskHash("$2a$...") != "(set)" {
		t.Error("maskHash must never return the hash")
	}
	l := parseBasicAuthFile("# users\r\nalice $2a$x\n\nbob\ncarol $2a$y extra\n")
	if len(l) != 2 || l[0].user != "alice" || l[1].hash != "$2a$y" {
		t.Errorf("parseBasicAuthFile = %+v", l)
	}
	if got := uniq([]string{"a", "b", "a"}); len(got) != 2 {
		t.Errorf("uniq = %v", got)
	}
	if plural(1) != "" || plural(2) != "s" {
		t.Error("plural")
	}
	if roundDur(1500*time.Millisecond) != "2s" || roundDur(90*time.Minute) != "1h30m" {
		t.Errorf("roundDur = %q %q", roundDur(1500*time.Millisecond), roundDur(90*time.Minute))
	}
	if humanLeft(72*time.Hour) != "3 days" || humanLeft(5*time.Hour) != "5 hours" {
		t.Error("humanLeft")
	}
	taken := map[string]bool{"Web": true, "Web (imported)": true}
	if got := uniqueName("Web", func(s string) bool { return taken[s] }); got != "Web (imported 2)" {
		t.Errorf("uniqueName = %q", got)
	}
	e := errors.New("x")
	if firstErr(nil, e, errors.New("y")) != e || firstErr() != nil {
		t.Error("firstErr")
	}
	if errOr(e, "m") != e || errOr(nil, "m").Error() != "m" {
		t.Error("errOr")
	}
	kv := sortKV([]kvCount{{"a", 1}, {"b", 3}, {"c", 2}})
	if kv[0].Key != "b" || kv[2].Key != "a" {
		t.Errorf("sortKV = %v", kv)
	}
}

// Security: the public status page escapes every admin-entered text.
func TestStatusPageEscapes(t *testing.T) {
	x := `<script>alert(1)</script>`
	up := 99.5
	out := renderStatusHTML(statusDoc{Title: x, Intro: x, Overall: "down", Overview: x, Updated: time.Now(),
		Services: []statusEntry{{Name: x, Desc: x, State: "down", Label: x, Uptime24h: &up, Until: `2026-01-01T00:00:00Z"><script>`}}})
	if strings.Contains(out, x) || strings.Count(out, "<script>") != 1 {
		t.Fatalf("unescaped text in status page:\n%s", out)
	}
	if !strings.Contains(out, "99.50% (24 h)") {
		t.Error("uptime missing")
	}
	if empty := renderStatusHTML(statusDoc{Title: "S", Overall: "up"}); !strings.Contains(empty, "No services") {
		t.Error("empty list text missing")
	}
}

// The status page's appearance settings: theme, accent, logo, footer, refresh and custom
// CSS, with every admin text kept inside its element.
func TestStatusPageAppearance(t *testing.T) {
	x := `<script>alert(1)</script>`
	look := models.StatusPageSettings{Theme: "light", AccentColor: "#AA00cc", LogoURL: `javascript:alert(1)`, Footer: x,
		RefreshSec: 5, CustomCSS: `h1{color:red}</style><script>alert(1)</script>`}
	out := renderStatusHTML(statusDoc{Title: "S", Overall: "up", Updated: time.Now(), Look: look})
	for _, want := range []string{"color-scheme:light;", "--accent:#aa00cc", `content="15"`, "refreshes every 15 seconds", `h1{color:red}\3c /style>`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "javascript:") || strings.Count(out, "<script>") != 1 || strings.Contains(out, "</style><script>") {
		t.Fatalf("unsafe output:\n%s", out)
	}
	look = models.StatusPageSettings{Theme: "auto", LogoURL: "https://example.com/logo.png", HideUpdated: true, RefreshSec: 0}
	out = renderStatusHTML(statusDoc{Title: "S", Overall: "up", Updated: time.Now(), Look: look})
	if !strings.Contains(out, "prefers-color-scheme:dark") || !strings.Contains(out, `<img class="logo" src="https://example.com/logo.png"`) ||
		strings.Contains(out, "http-equiv") || strings.Contains(out, "Updated ") {
		t.Errorf("auto theme, logo, no refresh, hidden update line:\n%s", out)
	}
}
