package handlers

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

func statusTestHandler(t *testing.T) (*Handler, *database.DB) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h := New(db, auth.New(db, "", ""), caddy.NewSupervisor("caddy", "http://127.0.0.1:1", tmp, db),
		caddy.NewMetricsCollector("http://127.0.0.1:1"), caddyfile.New(db, tmp, "http://127.0.0.1:1"),
		plugins.New(db, "go", "xcaddy", "caddy", tmp), audit.New(db))
	return h, db
}

func mkStatusHost(t *testing.T, db *database.DB, name string, sp models.HostStatusPage) int64 {
	t.Helper()
	id, err := db.CreateHost(&models.Host{Name: name, Hostnames: name + ".example.com", Type: "reverse_proxy", Enabled: true, Port443: true,
		DestScheme: "http", DestHost: "127.0.0.1", DestPort: "80", TLSMode: "global", StatusPage: sp,
		Health: models.HostHealth{Mode: models.HealthOff}})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Hosts choose their own place on the status page; the page only sets the default.
func TestStatusPageHostSettings(t *testing.T) {
	h, db := statusTestHandler(t)
	mkStatusHost(t, db, "shown", models.HostStatusPage{Include: "show", Name: "Public App", Description: "Media"})
	mkStatusHost(t, db, "hidden", models.HostStatusPage{Include: "hide"})
	mkStatusHost(t, db, "plain", models.HostStatusPage{})
	if got, _ := db.ListHosts(); len(got) != 3 || got[0].StatusPage.Name != "Public App" {
		t.Fatalf("status_page not stored: %+v", got)
	}
	for _, def := range []string{"all", "none"} {
		sp := models.DefaultStatusPageSettings()
		sp.DefaultInclude = def
		doc := h.buildStatus(sp.Normalized())
		if len(doc.Services) != 1 || doc.Services[0].Name != "Public App" || doc.Services[0].Desc != "Media" {
			t.Errorf("default %s: services = %+v", def, doc.Services)
		}
	}
}

// The old global host list and names move onto the hosts once.
func TestStatusPageMigration(t *testing.T) {
	h, db := statusTestHandler(t)
	_ = h
	a := mkStatusHost(t, db, "a", models.HostStatusPage{})
	b := mkStatusHost(t, db, "b", models.HostStatusPage{})
	old := models.DefaultStatusPageSettings()
	old.HostIDs = []int64{a}
	old.Names = map[string]string{"1": "Alpha", "2": "Beta"}
	if err := db.SaveStatusPageSettings(old); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateStatusPageHosts(); err != nil {
		t.Fatal(err)
	}
	s := db.GetStatusPageSettings()
	if s.DefaultInclude != "none" || len(s.HostIDs) != 0 || len(s.Names) != 0 {
		t.Errorf("settings after migration: %+v", s)
	}
	ha, _ := db.GetHost(a)
	hb, _ := db.GetHost(b)
	if ha.StatusPage.Include != "show" || ha.StatusPage.Name != "Alpha" {
		t.Errorf("host a: %+v", ha.StatusPage)
	}
	if hb.StatusPage.Include != "" || hb.StatusPage.Name != "Beta" {
		t.Errorf("host b: %+v", hb.StatusPage)
	}
}

// Enabling the status page creates its host; the two switches follow each other.
func TestStatusHostLinked(t *testing.T) {
	h, db := statusTestHandler(t)
	sp := models.DefaultStatusPageSettings()
	sp.Hostname = "status.example.com" // old "publish on hostname" value
	sp.Enabled = true
	if err := db.SaveStatusPageSettings(sp); err != nil {
		t.Fatal(err)
	}
	h.migrateStatusHost()
	sp = db.GetStatusPageSettings()
	hst := h.statusHost(sp)
	if hst == nil || !hst.Enabled || hst.Hostnames != "status.example.com" || sp.Hostname != "" {
		t.Fatalf("status host not created from the old hostname: %+v %+v", sp, hst)
	}
	out, err := h.generator.Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "status.example.com") || !strings.Contains(out, "@cmddy_status_paths") {
		t.Errorf("status host not rendered:\n%s", out)
	}

	// Disabling the page disables the host.
	if err := h.applyStatusEnabled(false); err != nil {
		t.Fatal(err)
	}
	if x, _ := db.GetHost(hst.ID); x.Enabled {
		t.Error("host still enabled after the page was disabled")
	}
	// Enabling the host on Sites & Routes enables the page.
	if err := db.SetHostEnabled(hst.ID, true); err != nil {
		t.Fatal(err)
	}
	sp.Enabled = false
	_ = db.SaveStatusPageSettings(sp)
	h.syncStatusFromHosts()
	if !db.GetStatusPageSettings().Enabled {
		t.Error("page not enabled after its host was")
	}
	// Deleting the host disables the page and unlinks it.
	if err := db.DeleteHost(hst.ID); err != nil {
		t.Fatal(err)
	}
	h.syncStatusFromHosts()
	if s := db.GetStatusPageSettings(); s.Enabled || s.HostID != 0 {
		t.Errorf("page after host delete: %+v", s)
	}
	// Enabling again creates a new host without a hostname, which isn't rendered yet.
	if err := h.applyStatusEnabled(true); err != nil {
		t.Fatal(err)
	}
	if x := h.statusHost(db.GetStatusPageSettings()); x == nil || x.Hostnames != "" {
		t.Fatalf("new status host: %+v", x)
	}
	if out, _ := h.generator.Render(); strings.Contains(out, "@cmddy_status_paths") {
		t.Error("status host without a hostname was rendered")
	}
}
