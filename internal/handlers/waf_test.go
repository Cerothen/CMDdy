package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/models"
)

func wafReq(method, path, body string, ck *http.Cookie) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(ck)
	return req
}

// A Coraza line as Caddy writes it, for the request with the given unique id.
func corazaLine(msg string) string {
	b, _ := json.Marshal(map[string]any{"level": "error", "ts": 1700000000.0, "logger": "http.handlers.waf", "msg": msg})
	return string(b)
}

func TestWAFEventsAndExclusions(t *testing.T) {
	h, mux := routeTestServer(t)
	host := &models.Host{Name: "Shop", Hostnames: "shop.example.com", Type: "reverse_proxy", Enabled: true}
	hid, err := h.db.CreateHost(host)
	if err != nil {
		t.Fatal(err)
	}
	host.ID = hid
	h.waf.HandleLogLine(corazaLine(`[client "203.0.113.5"] Coraza: Warning. SQL Injection Attack Detected via libinjection [file "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "46"] [id "942100"] [rev ""] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&sos found within ARGS:q: it's o'clock"] [severity "critical"] [ver "OWASP_CRS/4.0.0"] [maturity "0"] [accuracy "0"] [tag "attack-sqli"] [hostname "10.0.0.2"] [uri "/products/12345?q=it's"] [unique_id "abc123"]`))
	h.waf.HandleLogLine(corazaLine(`[client "203.0.113.5"] Coraza: Access denied (phase 2). Inbound Anomaly Score Exceeded (Total Score: 5) [file "@owasp_crs/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "222"] [id "949110"] [rev ""] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] [data ""] [severity "emergency"] [ver "OWASP_CRS/4.0.0"] [maturity "0"] [accuracy "0"] [hostname "10.0.0.2"] [uri "/products/12345?q=it's"] [unique_id "abc123"]`))
	h.waf.HandleLogLine(corazaLine(`[client "203.0.113.5"] Coraza: Warning. ` + caddyfile.WAFMarkerPrefix + jsonInt(hid) + ` score 5 [file ""] [line "0"] [id "9999"] [rev ""] [msg "` + caddyfile.WAFMarkerPrefix + jsonInt(hid) + ` score 5"] [data ""] [severity "notice"] [ver ""] [maturity "0"] [accuracy "0"] [hostname "10.0.0.2"] [uri "/products/12345?q=it's"] [unique_id "abc123"]`))

	ck := login(t, mux, "superadmin", "secret123")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, wafReq(http.MethodGet, "/api/threat/waf/events", "", ck))
	if rec.Code != http.StatusOK {
		t.Fatalf("events: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Events []struct {
			HostID        int64  `json:"host_id"`
			HostName      string `json:"host_name"`
			Blocked       bool   `json:"blocked"`
			Score         int    `json:"score"`
			SuggestedPath string `json:"suggested_path"`
			Rules         []struct {
				ID       int    `json:"id"`
				Variable string `json:"variable"`
				Category string `json:"category"`
				Scoring  bool   `json:"scoring"`
			} `json:"rules"`
		} `json:"events"`
		TopRules []struct {
			ID int `json:"id"`
		} `json:"top_rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Events) != 1 {
		t.Fatalf("want 1 event, got %s", rec.Body.String())
	}
	ev := resp.Events[0]
	if ev.HostID != host.ID || ev.HostName != "Shop" || !ev.Blocked || ev.Score != 5 || ev.SuggestedPath != "/products/" {
		t.Errorf("unexpected event %+v", ev)
	}
	if len(ev.Rules) != 2 || ev.Rules[0].Variable != "ARGS:q" || ev.Rules[0].Category != "SQL injection" || !ev.Rules[0].Scoring || ev.Rules[1].Scoring {
		t.Errorf("unexpected rules %+v", ev.Rules)
	}
	if len(resp.TopRules) != 1 || resp.TopRules[0].ID != 942100 {
		t.Errorf("unexpected top rules %+v", resp.TopRules)
	}

	// Add the suggested exclusion, then remove it.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, wafReq(http.MethodPost, "/api/threat/waf/exclusions",
		`{"host_id":`+jsonInt(host.ID)+`,"rule_id":942100,"path":"/products/","variable":"ARGS:q"}`, ck))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	list, _ := h.db.ListWAFExclusions()
	if len(list) != 1 || list[0].CreatedBy != "superadmin" {
		t.Fatalf("stored %+v", list)
	}
	if gs, _ := h.db.GetGlobalSettings(); gs == nil || !gs.PendingReload {
		t.Error("an exclusion does not mark the configuration pending")
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, wafReq(http.MethodPost, "/api/threat/waf/exclusions", `{"rule_id":942100,"path":"/a b"}`, ck))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad path: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, wafReq(http.MethodDelete, "/api/threat/waf/exclusions/"+jsonInt(list[0].ID), "", ck))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if list, _ := h.db.ListWAFExclusions(); len(list) != 0 {
		t.Errorf("not deleted: %+v", list)
	}
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
