package database

import (
	"path/filepath"
	"testing"
)

func intp(v int) *int { return &v }

// v16: a v15 database gets the dashboard tables; dashboards save per user (the config.yaml
// admin included), save in parts, reset, and go away with their user.
func TestDashboardsPerUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d16.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TABLE dashboard_widget_settings`, `DROP TABLE dashboard_widgets`, `DROP TABLE dashboards`, `PRAGMA user_version = 15`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	uid, err := db.CreateUser("dash", "x", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.GetDashboard(uid)
	if err != nil || d.RefreshMs != nil || len(d.Widgets) != 0 || len(d.Settings) != 0 {
		t.Fatalf("empty dashboard: %+v %v", d, err)
	}
	full := &Dashboard{
		RefreshMs: intp(2000),
		Widgets:   []DashboardWidget{{ID: "health", X: intp(0), Y: intp(0), W: 12, Auto: true}, {ID: "perf", W: 6, H: intp(30), Hidden: true}},
		Settings:  map[string]map[string]string{"g-country-map": {"range": "604800", "outcome": "blocked"}},
	}
	if err := db.SaveDashboard(uid, full); err != nil {
		t.Fatal(err)
	}
	// The config.yaml admin (user 0) has a dashboard of its own.
	if err := db.SaveDashboard(0, &Dashboard{RefreshMs: intp(0)}); err != nil {
		t.Fatal(err)
	}
	d, _ = db.GetDashboard(uid)
	if *d.RefreshMs != 2000 || len(d.Widgets) != 2 || d.Widgets[0].ID != "health" || d.Widgets[1].ID != "perf" ||
		d.Widgets[1].X != nil || *d.Widgets[1].H != 30 || !d.Widgets[1].Hidden || !d.Widgets[0].Auto || d.Settings["g-country-map"]["outcome"] != "blocked" {
		t.Fatalf("saved dashboard: %+v", d)
	}
	if a, _ := db.GetDashboard(0); a.RefreshMs == nil || *a.RefreshMs != 0 || len(a.Widgets) != 0 {
		t.Fatalf("admin dashboard: %+v", a)
	}
	// A partial save changes only what it names.
	if err := db.SaveDashboard(uid, &Dashboard{Settings: map[string]map[string]string{"g-country-map": {"range": "21600"}}}); err != nil {
		t.Fatal(err)
	}
	d, _ = db.GetDashboard(uid)
	if *d.RefreshMs != 2000 || len(d.Widgets) != 2 || d.Settings["g-country-map"]["range"] != "21600" || d.Settings["g-country-map"]["outcome"] != "" {
		t.Fatalf("partial save: %+v", d)
	}
	if err := db.ResetDashboard(0); err != nil {
		t.Fatal(err)
	}
	if a, _ := db.GetDashboard(0); a.RefreshMs != nil {
		t.Error("admin dashboard not reset")
	}
	if err := db.DeleteUser(uid); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"dashboards", "dashboard_widgets", "dashboard_widget_settings"} {
		var n int
		_ = db.conn.QueryRow(`SELECT COUNT(*) FROM ` + tbl).Scan(&n)
		if n != 0 {
			t.Errorf("%s: %d rows left after the user was deleted", tbl, n)
		}
	}
}
