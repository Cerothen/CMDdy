package handlers

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The full export keeps CMDdy's snippets unless ?snippets=0; a host's own Caddyfile
// download always has everything written out in its block.
func TestCaddyfileExportSnippets(t *testing.T) {
	_, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	rec := doJSON(mux, "POST", "/api/hosts", `{"name":"a","hostnames":"a.example.com","type":"reverse_proxy","dest_host":"10.0.0.1","dest_port":"80","enabled":true,"fail2ban_mode":"on"}`, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("create host: %d %s", rec.Code, rec.Body.String())
	}
	var host struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &host)

	full := doJSON(mux, "GET", "/api/caddyfile/export", "", admin, nil).Body.String()
	if !strings.Contains(full, "import cmddy_") {
		t.Fatalf("full export has no snippets:\n%s", full)
	}
	for name, path := range map[string]string{
		"full without snippets": "/api/caddyfile/export?snippets=0",
		"host":                  fmt.Sprintf("/api/hosts/%d/export", host.ID),
	} {
		rec := doJSON(mux, "GET", path, "", admin, nil)
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, "a.example.com") {
			t.Fatalf("%s: %d\n%s", name, rec.Code, body)
		}
		if strings.Contains(body, "import cmddy_") || strings.Contains(body, "(cmddy_") {
			t.Errorf("%s export still uses snippets:\n%s", name, body)
		}
	}
}
