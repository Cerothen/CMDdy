package database

import (
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestUnmovedIDs(t *testing.T) {
	before := map[int64]int{1: 0, 2: 1, 3: 2, 4: 3, 5: 4}
	// Host 5 dragged to the top: only it moved.
	got := unmovedIDs([]int64{5, 1, 2, 3, 4}, before)
	if len(got) != 4 || got[5] {
		t.Fatalf("moved to top: %v", got)
	}
	// Host 2 dragged to the bottom.
	got = unmovedIDs([]int64{1, 3, 4, 5, 2}, before)
	if len(got) != 4 || got[2] {
		t.Fatalf("moved to bottom: %v", got)
	}
}

func TestReorderMarksOnlyMovedAndRevert(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ids []int64
	for i, n := range []string{"a", "b", "c", "d"} {
		id, err := db.CreateHost(&models.Host{Name: n, Hostnames: n + ".example.com", Type: "reverse_proxy", Enabled: true, DestHost: "10.0.0.1", SortOrder: i})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if _, err := db.CreateRoute(&models.Route{HostID: ids[0], PathMatcher: "/api/*", Type: "reverse_proxy", DestHost: "10.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	_ = db.ClearAllPending()
	if err := db.RecordAppliedHosts(false); err != nil {
		t.Fatal(err)
	}
	// Move d to the top.
	if err := db.ReorderHosts([]int64{ids[3], ids[0], ids[1], ids[2]}); err != nil {
		t.Fatal(err)
	}
	hosts, _ := db.ListHosts()
	for _, h := range hosts {
		if h.Pending != (h.ID == ids[3]) {
			t.Errorf("host %s pending=%v", h.Name, h.Pending)
		}
	}
	// Edit a and its routes, then revert it.
	a, _ := db.GetHost(ids[0])
	a.DestHost = "10.9.9.9"
	if err := db.UpdateHost(a); err != nil {
		t.Fatal(err)
	}
	rs, _ := db.ListRoutesByHost(ids[0])
	_ = db.DeleteRoute(rs[0].ID)
	got, err := db.RevertHost(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if got.DestHost != "10.0.0.1" || got.Pending {
		t.Errorf("reverted host %+v", got)
	}
	if rs2, _ := db.ListRoutesByHost(ids[0]); len(rs2) != 1 || rs2[0].ID != rs[0].ID || rs2[0].PathMatcher != "/api/*" {
		t.Errorf("routes not restored: %+v", rs2)
	}
	if _, err := db.RevertHost(ids[0] + 100); err != ErrNotApplied {
		t.Errorf("revert of unknown host: %v", err)
	}
}
