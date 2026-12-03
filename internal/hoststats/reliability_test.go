package hoststats

import (
	"fmt"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestNormHost(t *testing.T) {
	for in, want := range map[string]string{
		"App.Example.com:8443":   "app.example.com",
		"app.example.com.":       "app.example.com",
		"[2001:db8::1]:443":      "2001:db8::1",
		"[2001:db8::1]":          "2001:db8::1",
		"https://x.example.com/": "x.example.com",
		" X.example.COM ":        "x.example.com",
	} {
		if got := normHost(in); got != want {
			t.Errorf("normHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHostMatchingEdgeCases(t *testing.T) {
	db := newDB(t)
	id, err := db.CreateHost(&models.Host{Name: "v6", Hostnames: "[2001:db8::1]:8080\nhttps://Mixed.Example.com\n*.wild.example.com", Type: "reverse_proxy", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r := New(db)
	for _, h := range []string{"[2001:db8::1]:8080", "mixed.example.com.", "MIXED.example.com:443", "a.wild.example.com"} {
		if got := r.HostID(h); got != id {
			t.Errorf("HostID(%q) = %d, want %d", h, got, id)
		}
	}
	if got := r.HostID("a.b.wild.example.com"); got != 0 {
		t.Errorf("a wildcard covers one label only, got %d", got)
	}
	// A host added later is found once the list is invalidated (done on every apply).
	id2, _ := db.CreateHost(&models.Host{Name: "new", Hostnames: "new.example.com", Type: "reverse_proxy", Enabled: true})
	r.InvalidateHosts()
	if got := r.HostID("new.example.com"); got != id2 {
		t.Errorf("new host = %d, want %d", got, id2)
	}
}

func TestLogTimestampBucket(t *testing.T) {
	db := newDB(t)
	id, _ := db.CreateHost(&models.Host{Name: "a", Hostnames: "a.example.com", Type: "reverse_proxy", Enabled: true})
	r := New(db)
	old := time.Now().Add(-10 * time.Minute)
	r.HandleLogLine(fmt.Sprintf(`{"logger":"http.log.access","ts":%f,"request":{"host":"a.example.com","uri":"/"},"status":200}`, float64(old.UnixNano())/1e9))
	r.mu.Lock()
	_, ok := r.pending[[2]int64{id, Align(ResMinute, old).Unix()}]
	r.mu.Unlock()
	if !ok {
		t.Fatal("request not counted in the minute of its log timestamp")
	}
}

func TestRequeueMergesRows(t *testing.T) {
	r := New(newDB(t))
	r.AddHealth(1, true, 10)
	r.mu.Lock()
	var key [2]int64
	for k := range r.pending {
		key = k
	}
	r.mu.Unlock()
	r.requeue([]database.StatRow{{HostID: 1, Res: ResMinute, TS: key[1], Requests: 3, S2xx: 3, DurMaxMs: 9}, {HostID: 2, Res: ResMinute, TS: key[1], Requests: 1}})
	r.mu.Lock()
	defer r.mu.Unlock()
	if row := r.pending[key]; row == nil || row.Requests != 3 || row.HcOK != 1 || row.DurMaxMs != 9 {
		t.Fatalf("merged row %+v", row)
	}
	if row := r.pending[[2]int64{2, key[1]}]; row == nil || row.Requests != 1 {
		t.Fatalf("new row %+v", row)
	}
}

func TestFlushFailureKeepsCounts(t *testing.T) {
	db := newDB(t)
	r := New(db)
	r.AddHealth(1, true, 5)
	db.Close()
	if err := r.Flush(); err == nil {
		t.Skip("closed database accepted the write")
	}
	r.mu.Lock()
	n := len(r.pending)
	r.mu.Unlock()
	if n != 1 {
		t.Fatalf("pending after failed flush = %d, want 1", n)
	}
}
