package handlers

import (
	"encoding/json"
	"testing"
)

// Apply isn't offered when the configuration Caddy runs is already what a fresh render
// gives (an edit was undone, or changed nothing in the Caddyfile).
func TestNoPendingWhenAppliedMatchesRender(t *testing.T) {
	h, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	if rec := doJSON(mux, "POST", "/api/hosts", `{"name":"a","hostnames":"a.example.com","type":"reverse_proxy","dest_host":"10.0.0.1","dest_port":"80","enabled":true}`, admin, nil); rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	status := func() map[string]any {
		var st map[string]any
		_ = json.Unmarshal(doJSON(mux, "GET", "/api/status", "", admin, nil).Body.Bytes(), &st)
		return st
	}
	if st := status(); st["pending_reload"] != true {
		t.Fatalf("new host not pending: %v", st)
	}
	rendered, err := h.generator.Render()
	if err != nil {
		t.Fatal(err)
	}
	h.recordApplied(rendered)
	if st := status(); st["pending_reload"] != false || st["pending_hosts"] != float64(0) {
		t.Fatalf("still pending although the running config matches: %v", st)
	}
	// A real change is pending again at once.
	if rec := doJSON(mux, "POST", "/api/hosts", `{"name":"b","hostnames":"b.example.com","type":"reverse_proxy","dest_host":"10.0.0.2","dest_port":"80","enabled":true}`, admin, nil); rec.Code != 201 {
		t.Fatalf("create b: %d", rec.Code)
	}
	if st := status(); st["pending_reload"] != true {
		t.Fatalf("new change not pending: %v", st)
	}
}
