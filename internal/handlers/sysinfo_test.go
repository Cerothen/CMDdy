package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestSystemInfoEndpoint: signed-in users get host statistics; the dashboard
// permission covers it.
func TestSystemInfoEndpoint(t *testing.T) {
	_, mux := routeTestServer(t)
	if featureFor("/api/dashboard/system") != "dashboard" {
		t.Fatal("system stats must need the dashboard permission")
	}
	expect(t, mux, nil, "GET", "/api/dashboard/system", "", http.StatusUnauthorized)
	ck := login(t, mux, "superadmin", "secret123")
	var in struct {
		CPUs  int `json:"cpus"`
		Disks []struct {
			Total uint64 `json:"total"`
		} `json:"disks"`
		Process struct {
			Goroutines int `json:"goroutines"`
		} `json:"process"`
	}
	if err := json.Unmarshal([]byte(expect(t, mux, ck, "GET", "/api/dashboard/system", "", http.StatusOK)), &in); err != nil {
		t.Fatal(err)
	}
	if in.CPUs < 1 || in.Process.Goroutines < 1 {
		t.Fatalf("got %+v", in)
	}
}
