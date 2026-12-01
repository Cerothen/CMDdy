package handlers

import (
	"path/filepath"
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
