package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

// TestSnapshotLimitPinsAndPages: the limit counts only unpinned snapshots, pinned ones
// survive pruning, and the list is paged newest first.
func TestSnapshotLimitPinsAndPages(t *testing.T) {
	_, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	ok := []int{http.StatusOK}
	type listing struct {
		Snapshots []snapshotMeta `json:"snapshots"`
		Total     int            `json:"total"`
		Page      int            `json:"page"`
		Pages     int            `json:"pages"`
		Keep      int            `json:"keep"`
		Pinned    int            `json:"pinned"`
	}
	list := func(q string) listing {
		t.Helper()
		var l listing
		_ = json.Unmarshal([]byte(expect(t, mux, ck, "GET", "/api/snapshots"+q, "", ok...)), &l)
		return l
	}
	if l := list(""); l.Keep != 50 {
		t.Fatalf("default keep = %d, want 50", l.Keep)
	}
	expect(t, mux, ck, "PUT", "/api/snapshots/settings", `{"keep":0}`, http.StatusBadRequest)
	expect(t, mux, ck, "PUT", "/api/snapshots/settings", `{"keep":3}`, ok...)

	expect(t, mux, ck, "POST", "/api/snapshots", `{"note":"first"}`, ok...)
	first := list("").Snapshots[0].Name
	expect(t, mux, ck, "POST", "/api/snapshots/"+first+"/pin", `{"pinned":true}`, ok...)
	for i := 0; i < 5; i++ {
		expect(t, mux, ck, "POST", "/api/snapshots", fmt.Sprintf(`{"note":"n%d"}`, i), ok...)
	}
	l := list("?per_page=2")
	if l.Total != 4 || l.Pinned != 1 || l.Pages != 2 || len(l.Snapshots) != 2 {
		t.Fatalf("3 unpinned + 1 pinned in pages of 2, got %+v", l)
	}
	if l.Snapshots[0].Note != "n4" || l.Snapshots[1].Note != "n3" {
		t.Fatalf("not newest first: %q, %q", l.Snapshots[0].Note, l.Snapshots[1].Note)
	}
	l = list("?per_page=2&page=2")
	if l.Page != 2 || len(l.Snapshots) != 2 || l.Snapshots[1].Name != first || !l.Snapshots[1].Pinned {
		t.Fatalf("page 2 should end with the pinned oldest snapshot: %+v", l)
	}
	// Unpinning makes it count again: it is the oldest, so it goes.
	expect(t, mux, ck, "POST", "/api/snapshots/"+first+"/pin", `{"pinned":false}`, ok...)
	if l = list(""); l.Total != 3 || l.Pinned != 0 {
		t.Fatalf("after unpin: %+v", l)
	}
	expect(t, mux, ck, "POST", "/api/snapshots/20990101-000000/pin", `{"pinned":true}`, http.StatusNotFound)
}
