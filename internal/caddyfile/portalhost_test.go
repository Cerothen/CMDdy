package caddyfile

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// A portal with a linked host is served by that host (with its settings), not by the
// standalone portal site block; a disabled host takes the portal off.
func TestPortalServedByLinkedHost(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	hid, err := db.CreateHost(&models.Host{Name: "Sign-in Portal: Main", Hostnames: "auth.example.com", Type: models.HostTypePortal, Enabled: true, Port443: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveSecurityConfig(models.SecurityConfig{Portals: []models.SecurityPortal{{ID: 1, Name: "Main", Hostname: "auth.example.com",
		SigningKey: "0123456789abcdef0123456789abcdef", LocalStore: true, HostID: hid}}}); err != nil {
		t.Fatal(err)
	}
	g := New(db, tmp)
	out, err := g.Render()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "authenticate with cmddy_portal_1") != 1 || strings.Contains(out, "auth.example.com {\n\tlog\n\troute {") {
		t.Fatalf("portal not served once by its host:\n%s", out)
	}
	if !strings.Contains(out, "# caddy-security sign-in portal \"Main\"\n") {
		t.Errorf("portal comment missing:\n%s", out)
	}
	if err := db.SetHostEnabled(hid, false); err != nil {
		t.Fatal(err)
	}
	if out, _ = g.Render(); strings.Contains(out, "authenticate with") {
		t.Fatalf("disabled portal host still serves the portal:\n%s", out)
	}
}
