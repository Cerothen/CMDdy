package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

func TestUpdatesReleaseList(t *testing.T) {
	var tags []string
	for i := 1; i <= 10; i++ {
		tags = append(tags, fmt.Sprintf("v2026.%02d.01.0000", i))
	}
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var list []map[string]interface{}
		for i, tag := range tags {
			list = append(list, map[string]interface{}{"tag_name": tag, "html_url": "https://example.invalid/" + tag, "body": "notes",
				"prerelease": i%2 == 0, "published_at": time.Date(2026, time.Month(i+1), 1, 0, 0, 0, 0, time.UTC)})
		}
		_ = json.NewEncoder(w).Encode(list)
	}))
	defer gh.Close()
	old := AppVersion
	AppVersion = "2026.05.01.0000"
	defer func() { AppVersion = old }()
	h, mux := routeTestServer(t)
	h.updates.API = gh.URL
	h.updates.Version = AppVersion
	ck := login(t, mux, "superadmin", "secret123")

	code, b := call20(t, mux, ck, "GET", "/api/updates/releases", "")
	var v struct {
		Current  string `json:"current"`
		Releases []struct {
			Tag        string `json:"tag"`
			URL        string `json:"url"`
			Prerelease bool   `json:"prerelease"`
			Installed  bool   `json:"installed"`
			Older      bool   `json:"older"`
		} `json:"releases"`
	}
	if code != http.StatusOK || json.Unmarshal(b, &v) != nil {
		t.Fatalf("GET releases: %d %s", code, b)
	}
	if len(v.Releases) != 8 || v.Releases[0].Tag != "v2026.10.01.0000" || v.Releases[7].Tag != "v2026.03.01.0000" {
		t.Fatalf("want the 8 newest, newest first: %s", b)
	}
	pre, rel := 0, 0
	for _, r := range v.Releases {
		if r.Prerelease {
			pre++
		} else {
			rel++
		}
		if r.Installed != (r.Tag == "v2026.05.01.0000") || r.Older != (r.Tag < "v2026.05.01.0000") {
			t.Errorf("%s: installed=%v older=%v", r.Tag, r.Installed, r.Older)
		}
	}
	if pre == 0 || rel == 0 {
		t.Errorf("both releases and pre-releases must be listed: %s", b)
	}
	// The running release can't be installed again; a bad tag is refused.
	if code, b := call20(t, mux, ck, "POST", "/api/updates/install", `{"tag":"v2026.05.01.0000"}`); code != http.StatusConflict {
		t.Errorf("reinstall: %d %s", code, b)
	}
	if code, b := call20(t, mux, ck, "POST", "/api/updates/install", `{"tag":"latest; rm -rf"}`); code != http.StatusBadRequest {
		t.Errorf("bad tag: %d %s", code, b)
	}
}
