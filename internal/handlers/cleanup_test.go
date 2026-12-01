package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
)

// /api/status says when HTTPS is forced for every host, so the host editor can grey out its own toggle.
func TestStatusGlobalForceHTTPS(t *testing.T) {
	mux, c := round20Server(t)
	get := func() bool {
		code, b := call20(t, mux, c, "GET", "/api/status", "")
		if code != http.StatusOK {
			t.Fatalf("status: %d %s", code, b)
		}
		var st struct {
			Force *bool `json:"global_force_https"`
		}
		if err := json.Unmarshal(b, &st); err != nil || st.Force == nil {
			t.Fatalf("no global_force_https in %s", b)
		}
		return *st.Force
	}
	if get() {
		t.Fatal("forced before it was turned on")
	}
	if code, b := call20(t, mux, c, "PUT", "/api/settings", `{"global_force_https":true}`); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, b)
	}
	if !get() {
		t.Fatal("not reported as forced")
	}
}
