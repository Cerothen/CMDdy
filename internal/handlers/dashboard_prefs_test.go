package handlers

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
)

// Each user's dashboard is kept in the database and only that user reads or changes it.
func TestDashboardPrefsPerUser(t *testing.T) {
	_, mux := routeTestServer(t)
	viewer := login(t, mux, "viewer1", "pw1")
	read := func(ck *http.Cookie) database.Dashboard {
		t.Helper()
		rec := doJSON(mux, "GET", "/api/me/dashboard", "", ck, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("get: %d %s", rec.Code, rec.Body.String())
		}
		var d database.Dashboard
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := read(viewer); d.RefreshMs != nil || len(d.Widgets) != 0 {
		t.Fatalf("new user: %+v", d)
	}
	body := `{"refresh_ms":10000,"widgets":[{"id":"health","x":0,"y":0,"w":12,"auto":true},{"id":"g-country-map","w":6,"h":40,"auto":false,"hidden":false}],
		"settings":{"g-country-map":{"range":"604800","outcome":"blocked"}}}`
	if rec := doJSON(mux, "PUT", "/api/me/dashboard", body, viewer, nil); rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}
	d := read(viewer)
	if *d.RefreshMs != 10000 || len(d.Widgets) != 2 || *d.Widgets[1].H != 40 || d.Settings["g-country-map"]["range"] != "604800" {
		t.Fatalf("saved: %+v", d)
	}
	// Another user (the config.yaml admin here) has a dashboard of its own.
	admin := login(t, mux, "superadmin", "secret123")
	if a := read(admin); a.RefreshMs != nil || len(a.Widgets) != 0 {
		t.Fatalf("admin sees another user's dashboard: %+v", a)
	}
	for _, bad := range []string{
		`{"refresh_ms":1234}`,
		`{"widgets":[{"id":"x","w":13}]}`,
		`{"widgets":[{"id":"a","w":3},{"id":"a","w":3}]}`,
		`{"widgets":[{"id":"<b>","w":3}]}`,
		`{"settings":{"g-country-map":{"bad key":"1"}}}`,
	} {
		if rec := doJSON(mux, "PUT", "/api/me/dashboard", bad, viewer, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, rec.Code)
		}
	}
	if rec := doJSON(mux, "DELETE", "/api/me/dashboard", "", viewer, nil); rec.Code != http.StatusOK {
		t.Fatalf("reset: %d", rec.Code)
	}
	if d := read(viewer); d.RefreshMs != nil || len(d.Widgets) != 0 || len(d.Settings) != 0 {
		t.Fatalf("after reset: %+v", d)
	}
	if rec := doJSON(mux, "GET", "/api/me/dashboard", "", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("signed out: %d", rec.Code)
	}
}
