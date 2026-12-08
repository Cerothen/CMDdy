package handlers

import (
	"net/http"
	"strings"
	"testing"
)

func TestErrorPagesAPI(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "GET", "/api/settings/error-pages", "")
	if code != http.StatusOK || !strings.Contains(string(b), `"code":"unknown"`) || !strings.Contains(string(b), `"name":"client_ip"`) {
		t.Fatalf("get: %d %s", code, b)
	}
	code, b = call20(t, mux, c, "PUT", "/api/settings/error-pages", `{"pages":[{"code":"403","mode":"page","title":"Nope"},{"code":"401","mode":"redirect","redirect_url":"https://login.example.com/"},{"code":"503","mode":"page"}]}`)
	if code != http.StatusOK || !strings.Contains(string(b), `"title":"Nope"`) {
		t.Fatalf("save: %d %s", code, b)
	}
	for _, bad := range []string{
		`{"pages":[{"code":"418","mode":"page"}]}`,
		`{"pages":[{"code":"403","mode":"bogus"}]}`,
		`{"pages":[{"code":"401","mode":"redirect","redirect_url":"javascript:alert(1)"}]}`,
		`{"pages":[{"code":"404","mode":"html","html":"{file.secret.key}"}]}`,
	} {
		if code, b := call20(t, mux, c, "PUT", "/api/settings/error-pages", bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, code, b)
		}
	}
	code, b = call20(t, mux, c, "POST", "/api/settings/error-pages/preview", `{"code":"403","mode":"page","title":"Hi {{host}}"}`)
	if code != http.StatusOK || !strings.Contains(string(b), "Hi app.example.com") {
		t.Fatalf("preview: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "PUT", "/api/settings", `{"unknown_host_action":"page"}`); code != http.StatusOK {
		t.Errorf("unknown hosts page mode: %d", code)
	}
}

func TestStatusPagePreviewUsesPostedSettings(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "POST", "/api/settings/status-page/preview", `{"title":"Preview Me","theme":"light","footer":"Call us"}`)
	if code != http.StatusOK || !strings.Contains(string(b), "Preview Me") || !strings.Contains(string(b), "Call us") || !strings.Contains(string(b), "color-scheme:light") {
		t.Fatalf("preview: %d %s", code, b)
	}
	// Nothing is saved.
	if _, b := call20(t, mux, c, "GET", "/api/settings/status-page", ""); strings.Contains(string(b), "Preview Me") {
		t.Error("preview saved the settings")
	}
}
