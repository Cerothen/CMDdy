package handlers

import (
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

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
