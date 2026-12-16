package handlers

import (
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// A regex path must compile and stay on one line; L4 routes never use one.
func TestRoutePathRegexValidation(t *testing.T) {
	for re, ok := range map[string]bool{`^/api/v[0-9]+/`: true, `^/a(b`: false, "": false, "^/a\n}": false} {
		r := models.Route{Type: "reverse_proxy", PathMatcher: re, PathRegex: true, DestHost: "10.0.0.1", DestPort: "80"}
		if err := validateRouteText(&r); (err == nil) != ok {
			t.Errorf("regex %q: err %v", re, err)
		}
	}
	r := models.Route{Type: "l4", PathRegex: true}
	_ = pathMatcherText(&r)
	if r.PathRegex {
		t.Error("L4 route kept path_regex")
	}
}

// Security: fields that reach the Caddyfile reject values that could split a token or
// close a block, including Unicode spaces Caddy splits on.
func TestValidateHostTextRejectsBreakouts(t *testing.T) {
	base := func() models.Host {
		return models.Host{Name: "App", Hostnames: "app.example.com", DestHost: "127.0.0.1", DestPort: "3000"}
	}
	bad := map[string]func(*models.Host){
		"dest host nbsp":       func(h *models.Host) { h.DestHost = "x } respond pwned {" },
		"dest host ls":         func(h *models.Host) { h.DestHost = "x }" },
		"dest host newline":    func(h *models.Host) { h.DestHost = "x\n}" },
		"dest host quote":      func(h *models.Host) { h.DestHost = "x\"y" },
		"dest port brace":      func(h *models.Host) { h.DestPort = "}" },
		"hostname brace":       func(h *models.Host) { h.Hostnames = "a.example.com }" },
		"hostname nbsp brace":  func(h *models.Host) { h.Hostnames = "a.example.com }" },
		"strip prefix heredoc": func(h *models.Host) { h.StripPrefix = "<<EOF" },
		"root unrepresentable": func(h *models.Host) { h.RootDir = "/srv/a`b\\" },
		"root quote escape":    func(h *models.Host) { h.RootDir = "/srv/a`\\\" }" },
		"name newline":         func(h *models.Host) { h.Name = "a\n}" },
		"headers block":        func(h *models.Host) { h.ProxyHeaders.Custom = "X-A 1\n}" },
		"custom config":        func(h *models.Host) { h.CustomConfig = "}\nevil.example {\n\trespond pwned" },
		"custom import file":   func(h *models.Host) { h.CustomConfig = "import /etc/passwd" },
		"colour":               func(h *models.Host) { h.Color = "#fff }" },
	}
	for name, set := range bad {
		h := base()
		set(&h)
		if err := validateHostText(&h); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := base()
	ok.RootDir = "/srv/my site/a`b"
	ok.ProxyHeaders.Custom = "X-Real-IP {remote_host}"
	ok.CustomConfig = "handle /a {\n\trespond \"}\" 200\n}"
	if err := validateHostText(&ok); err != nil {
		t.Errorf("valid host rejected: %v", err)
	}
}

// A redirect needs a single-token target and a redirect status code (0 becomes 302).
func TestRedirectFields(t *testing.T) {
	for _, c := range []struct {
		to   string
		code int
		ok   bool
		want int
	}{
		{"https://new.example.com{uri}", 0, true, 302},
		{" /new ", 308, true, 308},
		{"", 301, false, 0},
		{"https://a b", 301, false, 0},
		{"https://a\n}", 301, false, 0},
		{`"x"`, 301, false, 0},
		{"/x", 200, false, 0},
	} {
		r := models.Route{Type: models.TypeRedirect, PathMatcher: "/old/*", RedirectTo: c.to, RedirectCode: c.code}
		err := validateRouteText(&r)
		if (err == nil) != c.ok {
			t.Errorf("%q %d: err %v", c.to, c.code, err)
		}
		if c.ok && r.RedirectCode != c.want {
			t.Errorf("%q: code %d, want %d", c.to, r.RedirectCode, c.want)
		}
		h := models.Host{Name: "M", Hostnames: "m.example.com", Type: models.TypeRedirect, RedirectTo: c.to, RedirectCode: c.code}
		if err := validateHostText(&h); (err == nil) != c.ok {
			t.Errorf("host %q %d: err %v", c.to, c.code, err)
		}
	}
	// Other types ignore the redirect fields.
	r := models.Route{Type: "reverse_proxy", PathMatcher: "/a/*", DestHost: "10.0.0.1", DestPort: "80", RedirectCode: 999}
	if err := validateRouteText(&r); err != nil {
		t.Error(err)
	}
}
