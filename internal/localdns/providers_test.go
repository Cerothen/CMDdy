package localdns

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// apiLog records the requests a fake server received.
type apiLog struct {
	mu   sync.Mutex
	reqs []string
}

func (l *apiLog) add(r *http.Request, body string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, r.Method+" "+r.URL.EscapedPath()+" "+body)
}

func (l *apiLog) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.reqs {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

func fake(t *testing.T, h func(w http.ResponseWriter, r *http.Request, body string)) (*httptest.Server, *apiLog) {
	t.Helper()
	l := &apiLog{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		l.add(r, string(b))
		w.Header().Set("Content-Type", "application/json")
		h(w, r, string(b))
	}))
	t.Cleanup(srv.Close)
	return srv, l
}

func client(t *testing.T, provider, u string, cfg map[string]string) Client {
	t.Helper()
	s := models.LocalDNSServer{Provider: provider, URL: u, Config: cfg}
	if err := Validate(&s); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAdGuard(t *testing.T) {
	srv, l := fake(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/control/rewrite/list" {
			_, _ = io.WriteString(w, `[{"domain":"a.lan","answer":"10.0.0.1"},{"domain":"c.lan","answer":"other.lan"}]`)
		}
	})
	c := client(t, "adguard", srv.URL, map[string]string{"username": "admin", "password": "pw"})
	ctx := context.Background()
	recs, err := c.List(ctx, nil)
	if err != nil || len(recs) != 1 || recs[0] != (Record{Host: "a.lan", Type: "A", Value: "10.0.0.1"}) {
		t.Fatalf("%v %v", recs, err)
	}
	if _, err := c.Add(ctx, Record{Host: "b.lan", Type: "A", Value: "10.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, Record{Host: "a.lan", Type: "A", Value: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if !l.has(`POST /control/rewrite/add {"domain":"b.lan","answer":"10.0.0.2"}`) || !l.has(`POST /control/rewrite/delete {"domain":"a.lan","answer":"10.0.0.1"}`) {
		t.Fatalf("requests %v", l.reqs)
	}
	bad := client(t, "adguard", srv.URL, map[string]string{"username": "admin", "password": "wrong"})
	if _, err := bad.List(ctx, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestPiHole(t *testing.T) {
	srv, l := fake(t, func(w http.ResponseWriter, r *http.Request, body string) {
		switch {
		case r.URL.Path == "/api/auth" && r.Method == http.MethodPost:
			if !strings.Contains(body, `"password":"app"`) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"session":{"valid":true,"sid":"S1"}}`)
		case r.Header.Get("X-FTL-SID") != "S1":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/config/dns/hosts":
			_, _ = io.WriteString(w, `{"config":{"dns":{"hosts":["10.0.0.1 a.lan","fd00::1 a.lan b.lan"]}}}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/config/dns/hosts/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut:
			w.WriteHeader(http.StatusCreated)
		}
	})
	c := client(t, "pihole", srv.URL, map[string]string{"password": "app"})
	ctx := context.Background()
	recs, err := c.List(ctx, nil)
	if err != nil || len(recs) != 3 || recs[2].Host != "b.lan" || recs[2].Type != "AAAA" {
		t.Fatalf("%v %v", recs, err)
	}
	if id, err := c.Add(ctx, Record{Host: "c.lan", Type: "A", Value: "10.0.0.3"}); err != nil || id != "10.0.0.3 c.lan" {
		t.Fatalf("%q %v", id, err)
	}
	if err := c.Delete(ctx, recs[0]); err != nil {
		t.Fatal(err)
	}
	c.Close(ctx)
	if !l.has("PUT /api/config/dns/hosts/10.0.0.3%20c.lan") || !l.has("DELETE /api/config/dns/hosts/10.0.0.1%20a.lan") || !l.has("DELETE /api/auth") {
		t.Fatalf("requests %v", l.reqs)
	}
	if _, err := client(t, "pihole", srv.URL, map[string]string{"password": "x"}).List(ctx, nil); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestOPNsenseUnbound(t *testing.T) {
	srv, l := fake(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		if u, p, ok := r.BasicAuth(); !ok || u != "k" || p != "s" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/unbound/settings/searchHostOverride":
			_, _ = io.WriteString(w, `{"rows":[{"uuid":"u1","hostname":"a","domain":"home.lan","rr":"A (IPv4 address)","server":"10.0.0.1"},
				{"uuid":"u2","hostname":"m","domain":"home.lan","rr":"MX (Mail server)","server":""}]}`)
		case "/api/unbound/service/status":
			_, _ = io.WriteString(w, `{"status":"running"}`)
		case "/api/unbound/settings/searchHostAlias":
			_, _ = io.WriteString(w, `{"rows":[{"uuid":"al1","hostname":"www","domain":"Home.lan","host":"a.home.lan"}]}`)
		case "/api/unbound/settings/addHostOverride":
			_, _ = io.WriteString(w, `{"result":"saved","uuid":"u3"}`)
		case "/api/unbound/settings/delHostOverride/u1":
			_, _ = io.WriteString(w, `{"result":"deleted"}`)
		case "/api/unbound/service/reconfigure":
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := client(t, "opnsense_unbound", srv.URL, map[string]string{"key": "k", "secret": "s"})
	ctx := context.Background()
	recs, err := c.List(ctx, nil)
	if err != nil || len(recs) != 1 || recs[0] != (Record{Host: "a.home.lan", Type: "A", Value: "10.0.0.1", ID: "u1"}) {
		t.Fatalf("%v %v", recs, err)
	}
	if id, err := c.Add(ctx, Record{Host: "b.home.lan", Type: "A", Value: "10.0.0.2"}); err != nil || id != "u3" {
		t.Fatalf("%q %v", id, err)
	}
	names, err := c.(namesLister).Names(ctx)
	if err != nil || len(names) != 3 || names[1].Host != "m.home.lan" || names[2] != (Record{Host: "www.home.lan", ID: "al1"}) {
		t.Fatalf("%v %v", names, err)
	}
	if _, err := c.Add(ctx, Record{Host: "*.w.lan", Type: "A", Value: "10.0.0.2"}); err != nil || !l.has(`"hostname":"*"`) || !l.has(`"domain":"w.lan"`) {
		t.Fatalf("wildcard: %v %v", err, l.reqs)
	}
	if _, err := c.Add(ctx, Record{Host: "bare", Type: "A", Value: "10.0.0.2"}); err == nil {
		t.Fatal("a name without a domain must be refused")
	}
	if err := c.Delete(ctx, recs[0]); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if !l.has(`"description":"CMDdy"`) || !l.has(`"hostname":"b"`) || !l.has(`"domain":"home.lan"`) {
		t.Fatalf("requests %v", l.reqs)
	}
}

func TestOPNsenseDnsmasq(t *testing.T) {
	srv, l := fake(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		switch r.URL.Path {
		case "/api/dnsmasq/settings/searchHost":
			_, _ = io.WriteString(w, `{"rows":[{"uuid":"d1","host":"a","domain":"home.lan","ip":"10.0.0.1,fd00::1"}]}`)
		case "/api/dnsmasq/settings/addHost":
			_, _ = io.WriteString(w, `{"result":"saved","uuid":"d2"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := client(t, "opnsense_dnsmasq", srv.URL, map[string]string{"key": "k", "secret": "s"})
	recs, err := c.List(context.Background(), nil)
	if err != nil || len(recs) != 2 || recs[1].Type != "AAAA" || recs[1].ID != "d1" {
		t.Fatalf("%v %v", recs, err)
	}
	if _, err := c.Add(context.Background(), Record{Host: "b.home.lan", Type: "A", Value: "10.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	if !l.has(`"descr":"CMDdy"`) || !l.has(`"ip":"10.0.0.2"`) {
		t.Fatalf("requests %v", l.reqs)
	}
}

func TestTechnitiumCreatesAndRemovesOwnZone(t *testing.T) {
	var mu sync.Mutex
	zones := map[string][]map[string]any{} // zone -> records
	srv, _ := fake(t, func(w http.ResponseWriter, r *http.Request, body string) {
		mu.Lock()
		defer mu.Unlock()
		v, _ := url.ParseQuery(body)
		out := map[string]any{"status": "ok", "response": map[string]any{}}
		if v.Get("token") != "tok" {
			out = map[string]any{"status": "invalid-token", "errorMessage": "Invalid token"}
		} else {
			zone := v.Get("zone")
			if zone == "" {
				zone = v.Get("domain") // closest zone: only exact-name zones exist here
			}
			_, ok := zones[zone]
			switch r.URL.Path {
			case "/api/zones/create":
				zones[zone] = []map[string]any{{"name": zone, "type": "SOA"}}
			case "/api/zones/delete":
				delete(zones, zone)
			case "/api/zones/records/get", "/api/zones/records/add", "/api/zones/records/delete":
				if !ok {
					out = map[string]any{"status": "error", "errorMessage": "No authoritative zone was found for the domain: " + v.Get("domain")}
					break
				}
				switch r.URL.Path {
				case "/api/zones/records/get":
					out["response"] = map[string]any{"records": zones[zone]}
				case "/api/zones/records/add":
					zones[zone] = append(zones[zone], map[string]any{"name": v.Get("domain"), "type": v.Get("type"), "rData": map[string]string{"ipAddress": v.Get("ipAddress")}})
				case "/api/zones/records/delete":
					keep := []map[string]any{}
					for _, rec := range zones[zone] {
						if rec["type"] != v.Get("type") {
							keep = append(keep, rec)
						}
					}
					zones[zone] = keep
				}
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	c := client(t, "technitium", srv.URL, map[string]string{"token": "tok"})
	ctx := context.Background()
	if recs, err := c.List(ctx, []string{"a.lan"}); err != nil || len(recs) != 0 {
		t.Fatalf("%v %v", recs, err)
	}
	id, err := c.Add(ctx, Record{Host: "a.lan", Type: "A", Value: "10.0.0.1"})
	if err != nil || id != "zone:a.lan" {
		t.Fatalf("%q %v", id, err)
	}
	recs, err := c.List(ctx, []string{"a.lan"})
	if err != nil || len(recs) != 1 || recs[0].Value != "10.0.0.1" {
		t.Fatalf("%v %v", recs, err)
	}
	recs[0].ID = id
	if err := c.Delete(ctx, recs[0]); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if _, left := zones["a.lan"]; left {
		t.Fatal("zone CMDdy created was not deleted")
	}
}

// OPNsense has names its API doesn't list: when Unbound stops with a wildcard, the
// wildcard goes and the names it covered come back.
func TestOPNsenseWildcardRollback(t *testing.T) {
	defer func(d time.Duration) { unboundPoll = d }(unboundPoll)
	unboundPoll = time.Millisecond
	var mu sync.Mutex
	rows, next, live := map[string]map[string]string{}, 0, true
	srv, _ := fake(t, func(w http.ResponseWriter, r *http.Request, body string) {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]any{"status": "ok", "result": "deleted"}
		switch action := path.Base(r.URL.Path); {
		case action == "status":
			out["status"] = map[bool]string{true: "running", false: "stopped"}[live]
		case action == "searchHostOverride":
			list := []map[string]string{}
			for _, x := range rows {
				list = append(list, x)
			}
			out["rows"] = list
		case action == "addHostOverride":
			var req struct{ Host map[string]string }
			_ = json.Unmarshal([]byte(body), &req)
			next++
			req.Host["uuid"] = fmt.Sprint("u", next)
			rows[req.Host["uuid"]] = req.Host
			out["result"], out["uuid"] = "saved", req.Host["uuid"]
		case action == "reconfigure":
			live = true
			for _, x := range rows {
				live = live && x["hostname"] != "*"
			}
		case strings.Contains(r.URL.Path, "/delHostOverride/"):
			delete(rows, action)
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	e, m := newTestEngine(nil, models.Host{ID: 1, Enabled: true, Hostnames: "app.example.com"})
	m.certs = []models.WildcardCert{{Domain: "example.com"}}
	m.servers[0].Provider, m.servers[0].URL = "opnsense_unbound", srv.URL
	e.newClient = NewClient
	e.SyncAll(context.Background())
	m.servers[0].Wildcards = []string{"*.example.com"}
	res := e.SyncAll(context.Background())[0]
	if !strings.Contains(res.Error, "did not start with *.example.com") || !live || len(rows) != 1 || len(m.servers[0].Wildcards) != 0 || len(m.ledger) != 1 {
		t.Fatalf("%+v live %v rows %v ledger %v", res, live, rows, m.ledger)
	}
	if res = e.SyncAll(context.Background())[0]; res.Error != "" || res.Added+res.Removed+res.Restored != 0 {
		t.Fatalf("next sync %+v", res)
	}
}
