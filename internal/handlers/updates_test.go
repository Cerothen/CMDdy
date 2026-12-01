package handlers

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestUpdatesAPI(t *testing.T) {
	_, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")

	code, b := call20(t, mux, ck, "GET", "/api/updates", "")
	var v struct {
		Current  string                `json:"current"`
		Settings models.UpdateSettings `json:"settings"`
		Install  struct {
			Kind string `json:"kind"`
		} `json:"install"`
		CanRestart bool `json:"can_restart"`
	}
	if code != http.StatusOK || json.Unmarshal(b, &v) != nil {
		t.Fatalf("GET /api/updates: %d %s", code, b)
	}
	if v.Current != AppVersion || v.Settings != models.DefaultUpdateSettings() || v.Install.Kind == "" || v.CanRestart {
		t.Errorf("GET /api/updates = %s", b)
	}

	code, b = call20(t, mux, ck, "PUT", "/api/updates/settings", `{"mode":"auto","channel":"prerelease","interval_hours":6}`)
	if code != http.StatusOK || json.Unmarshal(b, &v) != nil {
		t.Fatalf("PUT /api/updates/settings: %d %s", code, b)
	}
	if want := (models.UpdateSettings{Mode: "auto", Channel: "prerelease", IntervalHours: 6}); v.Settings != want {
		t.Errorf("saved settings %+v, want %+v", v.Settings, want)
	}

	// Nothing newer is known before a check, so there is nothing to install.
	if code, b = call20(t, mux, ck, "POST", "/api/updates/install", ""); code != http.StatusConflict {
		t.Errorf("install without an update: %d %s", code, b)
	}
}
