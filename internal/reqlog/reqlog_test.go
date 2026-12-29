package reqlog

import (
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func line(status int, uri, ip, extra string) string {
	return fmt.Sprintf(`{"level":"info","ts":%f,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"%s","client_ip":"%s","proto":"HTTP/2.0","method":"GET","host":"app.example.com","uri":"%s","headers":{"User-Agent":["curl/8"]}},"bytes_read":0,"user_id":"","duration":0.012,"size":9,"status":%d%s}`,
		float64(time.Now().UnixMilli())/1000, ip, ip, uri, status, extra)
}

func TestRecordClassifySearch(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	set := models.DefaultRequestLogSettings()
	st.Settings = func() models.RequestLogSettings { return set }
	st.HostID = func(string) int64 { return 7 }
	hostCfg := models.HostRequestLog{}
	st.HostConfig = func(int64) (models.HostRequestLog, bool) { return hostCfg, false }

	st.HandleLogLine(line(200, "/ok?x=1", "203.0.113.5", `,"cmddy_up":"10.0.0.2:80","cmddy_upms":3.5`))
	st.HandleLogLine(line(403, "/acl", "203.0.113.6", `,"cmddy_rule":2,"cmddy_block":"acl"`))
	st.HandleLogLine(line(403, "/acl2", "203.0.113.6", `,"cmddy_rule":"","cmddy_block":"acl"`))
	st.HandleLogLine(line(429, "/rl", "198.51.100.1", ``))
	st.HandleLogLine(line(401, "/login", "198.51.100.2", `,"cmddy_auth":"forward_auth","cmddy_user":"bob"`))
	st.HandleLogLine(line(503, "/down", "198.51.100.3", `,"cmddy_event":"outage"`))
	st.HandleLogLine(line(502, "/err", "198.51.100.3", ``))
	st.HandleLogLine(line(0, "/f2b", "192.0.2.9", `,"cmddy_block":"fail2ban"`))
	st.HandleLogLine(`not json`)

	rows, total, err := st.Search(Filter{Sort: "ts"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 8 {
		t.Fatalf("total = %d, want 8", total)
	}
	want := []struct{ cat, reason string }{{"permitted", ""}, {"blocked_acl", "access list rule 2 · 403 Forbidden"}, {"blocked_acl", "access list default · 403 Forbidden"},
		{"blocked_ratelimit", "rate limit · 429 Too Many Requests"}, {"auth", "forward_auth sign-in required"}, {"outage", "down page shown"}, {"server_error", ""}, {"blocked_fail2ban", "fail2ban · connection closed"}}
	for i, w := range want {
		if rows[i].Category != w.cat || rows[i].Reason != w.reason {
			t.Errorf("row %d (%s): %s/%q, want %s/%q", i, rows[i].Path, rows[i].Category, rows[i].Reason, w.cat, w.reason)
		}
	}
	if rows[0].Query != "x=1" || rows[0].Path != "/ok" || rows[0].Upstream != "10.0.0.2:80" || rows[0].UpstreamMs != 3.5 {
		t.Errorf("row 0 fields: %+v", rows[0])
	}
	if rows[4].User != "bob" {
		t.Errorf("user = %q", rows[4].User)
	}

	for _, c := range []struct {
		f    Filter
		want int64
	}{
		{Filter{Blocked: true}, 4},
		{Filter{Status: "4xx"}, 4},
		{Filter{Status: "500-599"}, 2},
		{Filter{IP: "198.51.100.0/24"}, 4},
		{Filter{IP: "203.0.113.6"}, 2},
		{Filter{Path: "/acl*"}, 2},
		{Filter{Text: "curl"}, 8},
		{Filter{Categories: []string{"auth", "outage"}}, 2},
		{Filter{HostIDs: []int64{8}}, 0},
		// Comma-separated lists match any entry (the Requests page's multi-pick).
		{Filter{Status: "401, 429"}, 2},
		{Filter{IP: "203.0.113.5,198.51.100.0/24"}, 5},
		{Filter{Path: "/ok,/rl"}, 2},
		{Filter{Country: ","}, 8},
		{Filter{Hostname: "app.example.com,other.example.com"}, 8},
		{Filter{Hostname: "other.example.com"}, 0},
	} {
		if _, n, err := st.Search(c.f); err != nil || n != c.want {
			t.Errorf("%+v: %d (%v), want %d", c.f, n, err, c.want)
		}
	}
	sum, err := st.Summarize(Filter{})
	if err != nil || sum.Total != 8 || len(sum.Buckets) == 0 {
		t.Fatalf("summary %+v %v", sum, err)
	}
	// Totals gives the same numbers as the full summary.
	tot, err := st.Totals(Filter{})
	if err != nil || tot.Total != sum.Total || tot.P95Ms != sum.P95Ms || math.Abs(tot.AvgMs-sum.AvgMs) > 1e-6 {
		t.Fatalf("totals %+v %v, summary %+v", tot, err, sum)
	}
	if tot.Categories["blocked_acl"] != 2 || tot.Statuses[403] != 2 || tot.Statuses[502] != 1 {
		t.Errorf("totals by outcome: %+v", tot)
	}
	if none, err := st.Totals(Filter{HostIDs: []int64{8}}); err != nil || none.Total != 0 || none.P95Ms != 0 {
		t.Errorf("totals of nothing: %+v %v", none, err)
	}

	// Host turned off / custom categories.
	hostCfg = models.HostRequestLog{Mode: "custom", Categories: []string{"blocked_acl"}}
	st.HandleLogLine(line(200, "/skip", "203.0.113.5", ``))
	st.HandleLogLine(line(403, "/keep", "203.0.113.5", `,"cmddy_block":"acl"`))
	hostCfg = models.HostRequestLog{Mode: "off"}
	st.HandleLogLine(line(403, "/off", "203.0.113.5", `,"cmddy_block":"acl"`))
	if _, n, _ := st.Search(Filter{}); n != 9 {
		t.Errorf("after host filters total = %d, want 9", n)
	}

	// Row limit.
	set.MaxRows = 5
	if _, err := st.Prune(); err != nil {
		t.Fatal(err)
	}
	if _, n, _ := st.Search(Filter{}); n != 5 {
		t.Errorf("after prune total = %d, want 5", n)
	}
	if n, _ := st.Clear(0); n != 5 {
		t.Errorf("clear removed %d", n)
	}
}

func TestFlushFailureKeepsRows(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	st.HostID = func(string) int64 { return 1 }
	st.HandleLogLine(line(200, "/a", "203.0.113.5", ``))
	_ = st.db.Close()
	if err := st.Flush(); err == nil {
		t.Skip("closed database accepted the write")
	}
	st.mu.Lock()
	n := len(st.buf)
	st.mu.Unlock()
	if n != 1 {
		t.Fatalf("buffered rows after failed flush = %d, want 1", n)
	}
}

// TestRouteRequestLog checks a route's own request history choice overrides its host's.
func TestRouteRequestLog(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	set := models.DefaultRequestLogSettings()
	st.Settings = func() models.RequestLogSettings { return set }
	st.HostID = func(string) int64 { return 7 }
	st.HostConfig = func(int64) (models.HostRequestLog, bool) { return models.HostRequestLog{Mode: "off"}, false }
	st.RouteConfig = func(id int64) models.HostRequestLog {
		switch id {
		case 5:
			return models.HostRequestLog{Mode: "custom", Categories: []string{"permitted"}}
		case 6:
			return models.HostRequestLog{Mode: "off"}
		}
		return models.HostRequestLog{}
	}
	st.HandleLogLine(line(200, "/host-off", "203.0.113.5", ``))
	st.HandleLogLine(line(200, "/route5", "203.0.113.5", `,"cmddy_route":5`))
	st.HandleLogLine(line(404, "/route5-404", "203.0.113.5", `,"cmddy_route":5`))
	st.HandleLogLine(line(200, "/route6", "203.0.113.5", `,"cmddy_route":"6"`))
	st.HandleLogLine(line(200, "/route9", "203.0.113.5", `,"cmddy_route":9`))
	rows, total, err := st.Search(Filter{Sort: "ts"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || rows[0].Path != "/route5" {
		t.Fatalf("want only /route5 recorded, got %d rows: %+v", total, rows)
	}
}

// TestEarlyBlockFields checks aborted requests tagged with early log_append ("<key" on a
// Caddy that keeps the "<") are blocks, not server errors, and record how they ended.
func TestEarlyBlockFields(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	set := models.DefaultRequestLogSettings()
	st.Settings = func() models.RequestLogSettings { return set }
	st.HostID = func(string) int64 { return 7 }
	st.HandleLogLine(line(0, "/f2b", "192.0.2.9", `,"<cmddy_block":"fail2ban"`))
	st.HandleLogLine(line(0, "/cs", "192.0.2.10", `,"cmddy_block":"crowdsec"`))
	st.HandleLogLine(line(0, "/gone", "192.0.2.11", ``))
	st.HandleLogLine(line(403, "/as", "192.0.2.12", `,"cmddy_crowdsec":"on","cmddy_appsec":"appsec"`))
	st.HandleLogLine(line(200, "/ok", "192.0.2.13", `,"cmddy_appsec":""`))
	rows, _, err := st.Search(Filter{Sort: "ts"})
	if err != nil || len(rows) != 5 {
		t.Fatalf("rows %d, %v", len(rows), err)
	}
	want := []struct{ cat, reason string }{{"blocked_fail2ban", "fail2ban · connection closed"},
		{"blocked_crowdsec", "crowdsec · connection closed"}, {"server_error", ""},
		{"blocked_crowdsec", "crowdsec appsec rule · 403 Forbidden"}, {"permitted", ""}}
	for i, w := range want {
		if rows[i].Category != w.cat || rows[i].Reason != w.reason {
			t.Errorf("row %d: %s/%q, want %s/%q", i, rows[i].Category, rows[i].Reason, w.cat, w.reason)
		}
	}
}

// The maintenance page answers 503 on purpose: it gets its own outcome, not an error.
func TestMaintenancePageNotAnError(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.Settings = models.DefaultRequestLogSettings
	st.HostID = func(string) int64 { return 7 }
	st.HandleLogLine(line(503, "/maint", "198.51.100.4", `,"cmddy_event":"maintenance"`))
	rows, total, err := st.Search(Filter{})
	if err != nil || total != 1 {
		t.Fatalf("total %d (%v)", total, err)
	}
	if rows[0].Category != "maintenance" || rows[0].Reason != "maintenance page shown" {
		t.Errorf("row %s/%q", rows[0].Category, rows[0].Reason)
	}
	if Group("maintenance") == "error" {
		t.Error("maintenance grouped as an error")
	}
	sum, err := st.Summarize(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range sum.Buckets {
		if b.ByGroup["error"] != 0 {
			t.Errorf("bucket %d counts %d errors", b.TS, b.ByGroup["error"])
		}
	}
}

// The world map gets every country with its total and blocked counts, under the page's filters.
func TestSummaryCountryMap(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.Settings = models.DefaultRequestLogSettings
	st.HostID = func(string) int64 { return 7 }
	st.Locate = func(ip string) (string, string) {
		return map[string]string{"203.0.113.1": "CA", "203.0.113.2": "DE"}[ip], ""
	}
	st.HandleLogLine(line(200, "/a", "203.0.113.1", ``))
	st.HandleLogLine(line(403, "/b", "203.0.113.1", `,"cmddy_block":"acl"`))
	st.HandleLogLine(line(200, "/c", "203.0.113.1", ``))
	st.HandleLogLine(line(403, "/d", "203.0.113.2", `,"cmddy_block":"acl"`))
	st.HandleLogLine(line(200, "/e", "192.0.2.1", ``)) // no country: left off the map

	sum, err := st.Summarize(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	want := []CountryCount{{Key: "CA", Count: 3, Blocked: 1}, {Key: "DE", Count: 1, Blocked: 1}}
	if fmt.Sprint(sum.CountryMap) != fmt.Sprint(want) {
		t.Errorf("country map %v, want %v", sum.CountryMap, want)
	}
	sum, err = st.Summarize(Filter{Path: "/a,/d,/e"})
	if err != nil {
		t.Fatal(err)
	}
	want = []CountryCount{{Key: "CA", Count: 1}, {Key: "DE", Count: 1, Blocked: 1}}
	if fmt.Sprint(sum.CountryMap) != fmt.Sprint(want) {
		t.Errorf("filtered country map %v, want %v", sum.CountryMap, want)
	}
	// The dashboard widget reads the same counts without the rest of the summary.
	if got := st.CountryCounts(Filter{Path: "/a,/d,/e"}); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("country counts %v, want %v", got, want)
	}
	if got := st.CountryCounts(Filter{Blocked: true}); fmt.Sprint(got) != fmt.Sprint([]CountryCount{{Key: "CA", Count: 1, Blocked: 1}, {Key: "DE", Count: 1, Blocked: 1}}) {
		t.Errorf("blocked country counts %v", got)
	}
}
