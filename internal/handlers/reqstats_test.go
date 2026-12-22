package handlers

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Request totals are reused for a while, and counted again once the history is cleared.
func TestRequestStatsCached(t *testing.T) {
	h, _ := routeTestServer(t)
	if err := h.SetRequestsDB(filepath.Join(t.TempDir(), "requests.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.reqlog.Close() }) // Windows can't remove an open file
	h.reqlog.HostID = func(string) int64 { return 7 }
	add := func(status int) {
		h.reqlog.HandleLogLine(fmt.Sprintf(`{"ts":%d,"logger":"http.log.access.log0","request":{"client_ip":"203.0.113.5","method":"GET","host":"a.example.com","uri":"/"},"duration":0.01,"status":%d}`, time.Now().Unix(), status))
	}
	total := func() any { return h.requestStats([]int64{7}, time.Now().Add(-time.Hour).UnixMilli())["total"] }

	add(502)
	s := h.requestStats([]int64{7}, time.Now().Add(-time.Hour).UnixMilli())
	if s["total"] != int64(1) || s["server_errors"] != int64(1) || s["client_errors"] != int64(0) {
		t.Fatalf("stats %v", s)
	}
	add(502)
	if got := total(); got != int64(1) {
		t.Errorf("total %v right after, want the cached 1", got)
	}
	h.reqStats.clear()
	if got := total(); got != int64(2) {
		t.Errorf("total %v after clearing the cache, want 2", got)
	}
}
