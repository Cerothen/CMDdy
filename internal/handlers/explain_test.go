package handlers

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/waflog"
)

func explainHost(t *testing.T, h *Handler, mod func(*models.Host)) *models.Host {
	t.Helper()
	host := &models.Host{Name: "Shop", Hostnames: "shop.example.com", Type: "reverse_proxy", Enabled: true, DestHost: "10.0.0.2", DestPort: "80"}
	if mod != nil {
		mod(host)
	}
	id, err := h.db.CreateHost(host)
	if err != nil {
		t.Fatal(err)
	}
	host.ID = id
	return host
}

func hist(status int, cat string) simInput {
	return simInput{IP: net.ParseIP("203.0.113.9"), Path: "/admin", Method: "GET", Historical: true, Status: status, Category: cat, At: time.Now()}
}

func TestExplainBackendResponse(t *testing.T) {
	h, _ := routeTestServer(t)
	host := explainHost(t, h, nil)
	steps, verdict := h.simulate(host, hist(404, "client_error"))
	if verdict != "Rejected by the backend application (404)" {
		t.Fatalf("verdict %q steps %+v", verdict, steps)
	}
	if last := steps[len(steps)-1]; last.Rule != "Backend response" || last.Result != "block" {
		t.Fatalf("last step %+v", last)
	}
	if _, v := h.simulate(host, hist(200, "permitted")); v != "Allowed" {
		t.Fatalf("200 verdict %q", v)
	}
}

func TestExplainDriftAndAuth(t *testing.T) {
	h, _ := routeTestServer(t)
	host := explainHost(t, h, nil)
	in := hist(403, "blocked_ip")
	if _, v := h.simulate(host, in); v != "Allowed" || !recordedBlock(in) {
		t.Fatalf("a request blocked under an old config should pass now and be flagged: %q", v)
	}
	gid, err := h.db.CreateBasicAuthGroup(&models.BasicAuthGroup{Name: "Staff", SourceType: "inline"})
	if err != nil {
		t.Fatal(err)
	}
	authed := explainHost(t, h, func(x *models.Host) { x.BasicAuthGroupID = &gid; x.Hostnames = "auth.example.com" })
	if _, v := h.simulate(authed, hist(401, "auth")); v != "Blocked by Basic auth" {
		t.Fatalf("auth verdict %q", v)
	}
	authed.AuthBypassPaths = "/admin*"
	if _, v := h.simulate(authed, hist(401, "auth")); strings.Contains(v, "Basic auth") {
		t.Fatalf("bypassed path still blamed on auth: %q", v)
	}
}

func TestExplainWAFFromLoggedEvent(t *testing.T) {
	h, _ := routeTestServer(t)
	host := explainHost(t, h, func(x *models.Host) { x.WAF.Mode = "block" })
	marker := caddyfile.WAFMarkerPrefix + jsonInt(host.ID)
	h.waf.HandleLogLine(corazaLine(`[client "203.0.113.9"] Coraza: Warning. SQL Injection Attack Detected via libinjection [file "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "46"] [id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [data ""] [severity "critical"] [uri "/admin?q=1"] [unique_id "u1"]`))
	h.waf.HandleLogLine(corazaLine(`[client "203.0.113.9"] Coraza: Access denied (phase 2). Inbound Anomaly Score Exceeded (Total Score: 5) [file "@owasp_crs/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "222"] [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] [data ""] [severity "emergency"] [uri "/admin?q=1"] [unique_id "u1"]`))
	h.waf.HandleLogLine(corazaLine(`[client "203.0.113.9"] Coraza: Warning. ` + marker + ` score 5 [file ""] [line "0"] [id "9999"] [msg "` + marker + ` score 5"] [data ""] [severity "notice"] [uri "/admin?q=1"] [unique_id "u1"]`))
	ev := h.waf.List(waflogFilterAll(), nil)
	if len(ev) == 0 {
		t.Fatal("no firewall event recorded")
	}
	in := hist(403, "client_error")
	in.At = ev[0].Time
	steps, v := h.simulate(host, in)
	if v != "Blocked by Web application firewall" || steps[0].Rule != "Web application firewall" || !strings.Contains(steps[0].Detail, "942100") {
		t.Fatalf("verdict %q steps %+v", v, steps)
	}
	live := in
	live.Historical, live.At, live.Status = false, time.Time{}, 0
	if _, v := h.simulate(host, live); v != "Allowed" {
		t.Fatalf("a typed-in test is not blocked by a past firewall event: %q", v)
	}
}

func TestExplainByHostname(t *testing.T) {
	h, mux := routeTestServer(t)
	host := explainHost(t, h, nil)
	ck := login(t, mux, "superadmin", "secret123")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, wafReq(http.MethodPost, "/api/test-request", `{"host":"SHOP.example.com:443","ip":"203.0.113.9","path":"/x","method":"post"}`, ck))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out struct {
		HostID  int64  `json:"host_id"`
		Verdict string `json:"verdict"`
		Method  string `json:"method"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.HostID != host.ID || out.Verdict != "Allowed" || out.Method != "POST" {
		t.Fatalf("%+v", out)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, wafReq(http.MethodPost, "/api/test-request", `{"host":"nope.example.com","ip":"203.0.113.9"}`, ck))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown host: %d", rec.Code)
	}
}

func waflogFilterAll() waflog.Filter { return waflog.Filter{} }

// The tester walks the blocking checks in the generated order: an access list that
// closes the connection runs before the LAN-only rule that answers 403.
func TestExplainBlockOrder(t *testing.T) {
	h, _ := routeTestServer(t)
	alID, err := h.db.CreateAccessList(&models.AccessList{Name: "Nobody", DefaultAction: "deny", DenyAction: "abort"})
	if err != nil {
		t.Fatal(err)
	}
	host := explainHost(t, h, func(x *models.Host) { x.LANOnly = true; x.AccessListID = &alID })
	if _, v := h.simulate(host, hist(0, "")); v != `Blocked by Access list "Nobody"` {
		t.Fatalf("abort access list not checked first: %q", v)
	}
	al, _ := h.db.GetAccessList(alID)
	al.DenyAction = "403"
	if err := h.db.UpdateAccessList(al); err != nil {
		t.Fatal(err)
	}
	if _, v := h.simulate(host, hist(0, "")); v != "Blocked by LAN only" {
		t.Fatalf("403 access list ran before LAN only: %q", v)
	}
}
