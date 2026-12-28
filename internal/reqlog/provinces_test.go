package reqlog

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func provinceStore(t *testing.T, path string) *Store {
	t.Helper()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.Settings = models.DefaultRequestLogSettings
	st.HostID = func(string) int64 { return 7 }
	return st
}

func count(t *testing.T, st *Store, f Filter) int64 {
	t.Helper()
	_, n, err := st.Search(f)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Provinces are counted under their country, and can be filtered on after it.
func TestProvinceCountsAndFilter(t *testing.T) {
	st := provinceStore(t, filepath.Join(t.TempDir(), "r.db"))
	st.Locate = func(ip string) (string, string) {
		v := map[string][2]string{"203.0.113.1": {"CA", "ON"}, "203.0.113.2": {"CA", "QC"}, "203.0.113.3": {"CA", ""}, "203.0.113.4": {"US", "CA"}}[ip]
		return v[0], v[1]
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"} {
		st.HandleLogLine(line(200, "/", ip, ``))
	}
	st.HandleLogLine(line(403, "/", "203.0.113.1", `,"cmddy_block":"geoip"`))
	want := []CountryCount{
		{Key: "CA", Count: 5, Blocked: 1, Provinces: []ProvinceCount{{"ON", 3, 1}, {"QC", 1, 0}}},
		{Key: "US", Count: 1, Provinces: []ProvinceCount{{"CA", 1, 0}}},
	}
	if got := st.CountryCounts(Filter{}); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("counts %v, want %v", got, want)
	}
	for country, want := range map[string]int64{"CA": 5, "CA-ON": 3, "ca-qc": 1, "CA-UNK": 1, "US-CA": 1, "US-ON": 0, "CA-ON,US": 4} {
		if got := count(t, st, Filter{Country: country}); got != want {
			t.Errorf("country %s: %d rows, want %d", country, got, want)
		}
	}
}

func TestNetFilter(t *testing.T) {
	st := provinceStore(t, filepath.Join(t.TempDir(), "r.db"))
	lan := []string{"10.1.2.3", "192.168.1.9", "172.16.0.1", "172.31.255.1", "127.0.0.1", "::1", "fd12:3456::1"}
	public := []string{"203.0.113.1", "172.15.0.1", "172.32.0.1", "11.0.0.1", "192.169.1.1", "2001:db8::1", "fe80::1"}
	for _, ip := range append(append([]string{}, lan...), public...) {
		st.HandleLogLine(line(200, "/", ip, ``))
	}
	for f, want := range map[string]int{"": len(lan) + len(public), NetLAN: len(lan), NetPublic: len(public)} {
		if got := count(t, st, Filter{Net: f}); got != int64(want) {
			t.Errorf("net %q: %d rows, want %d", f, got, want)
		}
	}
	if sum, err := st.Summarize(Filter{Net: NetLAN}); err != nil || sum.Total != int64(len(lan)) {
		t.Errorf("summary %+v, %v", sum, err)
	}
}

// A history from before the province column is upgraded, and its blanks can be filled in.
func TestUpgradeAndBackfill(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE requests (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts INTEGER NOT NULL, host_id INTEGER NOT NULL DEFAULT 0, host TEXT NOT NULL DEFAULT '',
		method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', query TEXT NOT NULL DEFAULT '',
		proto TEXT NOT NULL DEFAULT '', status INTEGER NOT NULL DEFAULT 0, duration_ms REAL NOT NULL DEFAULT 0,
		size INTEGER NOT NULL DEFAULT 0, bytes_in INTEGER NOT NULL DEFAULT 0, ip TEXT NOT NULL DEFAULT '',
		country TEXT NOT NULL DEFAULT '', user TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '',
		referer TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
		upstream TEXT NOT NULL DEFAULT '', upstream_ms REAL NOT NULL DEFAULT 0);
		INSERT INTO requests (ts, ip, country) VALUES (1,'203.0.113.1','CA'),(2,'203.0.113.1','CA'),(3,'203.0.113.2','US'),
			(4,'203.0.113.3',''),(5,'203.0.113.4','DE'),(6,'10.0.0.5','')`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	st := provinceStore(t, path)
	if n := count(t, st, Filter{}); n != 6 {
		t.Fatalf("%d rows after the upgrade, want 6", n)
	}
	st.Locate = func(ip string) (string, string) {
		switch ip {
		case "10.0.0.5":
			t.Error("a LAN address was looked up")
		case "203.0.113.4": // the database has no province for it
			return "DE", ""
		}
		return "CA", "ON"
	}
	if err := st.StartBackfill(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); st.Backfill().Running; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still running")
		}
	}
	if s := st.Backfill(); s.Error != "" || s.Cancelled || s.Total != 4 || s.Done != 4 || s.Filled != 3 {
		t.Errorf("status %+v", s)
	}
	// .1 is filled, .3 had no country either; .2 was in another country then, so it stays blank.
	for country, want := range map[string]int64{"CA-ON": 3, "US": 1, "US-UNK": 1, "DE-UNK": 1} {
		if got := count(t, st, Filter{Country: country}); got != want {
			t.Errorf("%s: %d rows, want %d", country, got, want)
		}
	}
	// Opening it again finds nothing left to upgrade.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Close()
}

func TestCancelBackfill(t *testing.T) {
	st := provinceStore(t, filepath.Join(t.TempDir(), "r.db"))
	for i := range backfillBatch + 50 {
		st.HandleLogLine(line(200, "/", fmt.Sprintf("203.0.%d.%d", i/250, i%250+1), ``))
	}
	started := make(chan struct{}, backfillBatch+50)
	st.Locate = func(string) (string, string) { started <- struct{}{}; return "CA", "ON" }
	if err := st.StartBackfill(); err != nil {
		t.Fatal(err)
	}
	if err := st.StartBackfill(); err != ErrBackfillRunning {
		t.Errorf("second start: %v", err)
	}
	<-started
	st.CancelBackfill()
	if s := st.Backfill(); s.Running || !s.Cancelled || s.Done >= s.Total {
		t.Errorf("status %+v", s)
	}
}
