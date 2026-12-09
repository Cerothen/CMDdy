package hoststats

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func newDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestRecordAndHistory(t *testing.T) {
	db := newDB(t)
	id, err := db.CreateHost(&models.Host{Name: "app", Hostnames: "app.example.com\n*.wild.example.com", Type: "reverse_proxy", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r := New(db)
	line := func(host string, status int, size int) string {
		return fmt.Sprintf(`{"level":"info","logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"1.2.3.4","host":%q,"method":"GET","uri":"/x?y=1"},"duration":0.05,"size":%d,"status":%d}`, host, size, status)
	}
	r.HandleLogLine(line("app.example.com", 200, 1000))
	r.HandleLogLine(line("APP.example.com:443", 502, 10))
	r.HandleLogLine(line("a.wild.example.com", 404, 5))
	r.HandleLogLine(line("other.com", 200, 5))
	r.HandleLogLine(`{"level":"error","logger":"http.log.error","msg":"dial tcp 10.0.0.1:80: i/o timeout","request":{"host":"app.example.com","uri":"/x"},"status":502}`)
	r.HandleLogLine(`{"level":"error","logger":"http.log.error","msg":"dial tcp 10.0.0.1:80: i/o timeout","request":{"host":"app.example.com","uri":"/y"},"status":502}`)
	r.AddHealth(id, true, 12)
	r.AddHealth(id, false, 0)
	b, total, err := r.History(id, "hour")
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 60 {
		t.Fatalf("buckets %d", len(b))
	}
	if total.Requests != 3 || total.S2xx != 1 || total.S4xx != 1 || total.S5xx != 1 || total.BytesOut != 1015 {
		t.Fatalf("total %+v", total)
	}
	if total.Uptime == nil || *total.Uptime != 50 || total.HcAvgMs != 12 {
		t.Fatalf("health %+v", total)
	}
	last := b[len(b)-1]
	if last.Requests != 3 {
		t.Fatalf("last bucket %+v", last)
	}
	recent, paths := r.Errors(id)
	if len(recent) != 1 || recent[0].Count != 2 {
		t.Fatalf("recent %+v", recent)
	}
	if len(paths) != 1 || paths[0].Path != "/x" || paths[0].Status != 502 { // 4xx paths are left out
		t.Fatalf("paths %+v", paths)
	}
	for _, rng := range []string{"day", "quarter", "years"} {
		_, tot, err := r.History(id, rng)
		if err != nil || tot.Requests != 3 {
			t.Fatalf("%s: %+v %v", rng, tot, err)
		}
	}
}

func TestCondenseKeepsTotals(t *testing.T) {
	db := newDB(t)
	now := time.Now()
	var rows []database.StatRow
	// one row per minute for 10 days back, plus some very old minutes
	for m := 0; m < 10*24*60; m += 7 {
		ts := Align(ResMinute, now.Add(-time.Duration(m)*time.Minute)).Unix()
		rows = append(rows, database.StatRow{HostID: 1, Res: ResMinute, TS: ts, Requests: 2, S2xx: 2, BytesOut: 100, DurSumMs: 10, DurMaxMs: float64(m % 50), HcOK: 1})
	}
	for d := 120; d < 130; d++ {
		ts := Align(ResDay, now.AddDate(0, 0, -d)).Unix()
		rows = append(rows, database.StatRow{HostID: 1, Res: ResDay, TS: ts, Requests: 5, S2xx: 5})
	}
	if err := db.AddStats(rows); err != nil {
		t.Fatal(err)
	}
	r := New(db)
	_, before, _ := r.History(1, "years")
	res, err := r.Condense(models.DefaultStatsSettings())
	if err != nil {
		t.Fatal(err)
	}
	if res.MinutesToHours == 0 || res.HoursToDays == 0 || res.DaysToWeeks == 0 {
		t.Fatalf("nothing condensed: %+v", res)
	}
	_, after, _ := r.History(1, "years")
	if before.Requests != after.Requests || before.BytesOut != after.BytesOut || before.HcOK != after.HcOK {
		t.Fatalf("totals changed: %+v vs %+v", before, after)
	}
	info := db.GetStatsInfo()
	if info.Rows["m"] > 4*60/7+2 { // whole hours are condensed, so up to one extra hour stays
		t.Fatalf("minutes left: %+v", info.Rows)
	}
	// Recent hour still has minute detail; last day has hour detail.
	hb, _, _ := r.History(1, "hour")
	n := 0
	for _, b := range hb {
		if b.Requests > 0 {
			n++
		}
	}
	if n < 5 {
		t.Fatalf("minute detail lost: %d", n)
	}
	// Running again is a no-op.
	res2, _ := r.Condense(models.DefaultStatsSettings())
	if res2.MinutesToHours != 0 || res2.HoursToDays != 0 {
		t.Fatalf("second condense changed rows: %+v", res2)
	}
}

// WebSockets stay out of the response times (their duration is how long they were open)
// and are listed with their client IP.
func TestWebSocketsExcludedFromLatency(t *testing.T) {
	db := newDB(t)
	id, err := db.CreateHost(&models.Host{Name: "ws", Hostnames: "ws.example.com", Type: "reverse_proxy", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r := New(db)
	r.HandleLogLine(`{"logger":"http.log.access","request":{"client_ip":"5.6.7.8","host":"ws.example.com","uri":"/"},"duration":0.1,"status":200}`)
	r.HandleLogLine(`{"logger":"http.log.access","request":{"client_ip":"9.9.9.9","host":"ws.example.com","uri":"/socket","headers":{"Upgrade":["websocket"]}},"duration":3600,"status":101}`)
	_, total, err := r.History(id, "hour")
	if err != nil {
		t.Fatal(err)
	}
	if total.Requests != 2 || total.WSReqs != 1 || total.AvgMs < 99 || total.AvgMs > 101 || total.MaxMs > 101 {
		t.Fatalf("total %+v", total)
	}
	ws := r.WebSockets(id)
	if len(ws) != 1 || ws[0].ClientIP != "9.9.9.9" || ws[0].Path != "/socket" || ws[0].Seconds != 3600 {
		t.Fatalf("websockets %+v", ws)
	}
}

// Maintenance page answers (503 on purpose) are counted with down-page requests, not as errors.
func TestMaintenanceNotCountedAsErrors(t *testing.T) {
	db := newDB(t)
	id, err := db.CreateHost(&models.Host{Name: "m", Hostnames: "m.example.com", Type: "reverse_proxy", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r := New(db)
	r.HandleLogLine(`{"logger":"http.log.access","request":{"client_ip":"5.6.7.8","host":"m.example.com","uri":"/"},"duration":0.01,"status":503,"cmddy_event":"maintenance"}`)
	r.HandleLogLine(`{"logger":"http.log.access","request":{"client_ip":"5.6.7.8","host":"m.example.com","uri":"/"},"duration":0.01,"status":502}`)
	_, total, err := r.History(id, "hour")
	if err != nil {
		t.Fatal(err)
	}
	if total.Requests != 2 || total.S5xx != 1 || total.DownReqs != 1 {
		t.Fatalf("total %+v", total)
	}
	if _, paths := r.Errors(id); len(paths) != 1 {
		t.Fatalf("error paths %+v", paths)
	}
}
