package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func portalHosts(t *testing.T, mux http.Handler, c *http.Cookie) []map[string]any {
	t.Helper()
	_, b := call20(t, mux, c, "GET", "/api/hosts", "")
	var hs []map[string]any
	_ = json.Unmarshal(b, &hs)
	var out []map[string]any
	for _, h := range hs {
		if h["type"] == "portal" {
			out = append(out, h)
		}
	}
	return out
}

// Adding a sign-in portal creates its linked host; the host's hostname flows back to the
// portal; the host can't be deleted by hand; removing the portal removes the host.
func TestPortalLinkedHost(t *testing.T) {
	mux, c := round20Server(t)
	portal := `{"portals":[{"id":0,"name":"Main","hostname":"auth.example.com","local_store":true}],"policies":[]}`
	if code, b := call20(t, mux, c, "PUT", "/api/security", portal); code != http.StatusOK {
		t.Fatalf("save portal: %d %s", code, b)
	}
	hs := portalHosts(t, mux, c)
	if len(hs) != 1 || hs[0]["hostnames"] != "auth.example.com" || hs[0]["name"] != "Sign-in Portal: Main" {
		t.Fatalf("portal hosts = %v", hs)
	}
	id := int64(hs[0]["id"].(float64))
	if code, b := call20(t, mux, c, "PUT", fmt.Sprintf("/api/hosts/%d", id), `{"hostnames":"login.example.com"}`); code != http.StatusOK {
		t.Fatalf("rename host: %d %s", code, b)
	}
	_, b := call20(t, mux, c, "GET", "/api/security", "")
	if !strings.Contains(string(b), `"hostname":"login.example.com"`) {
		t.Fatalf("portal hostname not synced: %s", b)
	}
	if !strings.Contains(string(b), `"portal_reach":{"1":{"cookie_domain":"","unreachable":[]}}`) {
		t.Fatalf("portal reach missing: %s", b)
	}
	if code, _ := call20(t, mux, c, "DELETE", fmt.Sprintf("/api/hosts/%d", id), ""); code != http.StatusBadRequest {
		t.Fatalf("deleting a portal host: %d", code)
	}
	if code, _ := call20(t, mux, c, "POST", "/api/hosts", `{"name":"x","hostnames":"x.example.com","type":"portal"}`); code != http.StatusBadRequest {
		t.Fatalf("creating a portal host by hand: %d", code)
	}
	if code, b := call20(t, mux, c, "PUT", "/api/security", `{"portals":[],"policies":[]}`); code != http.StatusOK {
		t.Fatalf("remove portal: %d %s", code, b)
	}
	if hs := portalHosts(t, mux, c); len(hs) != 0 {
		t.Fatalf("portal host left behind: %v", hs)
	}
}
