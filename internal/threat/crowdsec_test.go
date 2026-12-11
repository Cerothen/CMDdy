package threat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fakeLAPI(t *testing.T) (*httptest.Server, *[]string) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		switch {
		case r.URL.Path == "/v1/watchers/login":
			// Like the real LAPI: a User-Agent without exactly one slash fails the login.
			if len(strings.Split(r.UserAgent(), "/")) != 2 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["machine_id"] != "cc" || body["password"] != "pw" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "200", "token": "tok", "expire": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case r.URL.Path == "/v1/decisions" && r.Method == http.MethodGet:
			if r.Header.Get("X-Api-Key") != "key" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if r.URL.Query().Get("ip") == "1.2.3.4" {
				_, _ = w.Write([]byte(`[{"id":7,"type":"ban","scope":"Ip","value":"1.2.3.4","origin":"crowdsec","scenario":"crowdsecurity/http-probing","duration":"3h"}]`))
				return
			}
			_, _ = w.Write([]byte("null"))
		case strings.HasPrefix(r.URL.Path, "/v1/") && r.Header.Get("Authorization") != "Bearer tok":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/v1/alerts" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[{"id":1,"scenario":"crowdsecurity/ssh-bf","created_at":"2026-11-29T10:00:00Z","events_count":6,
				"source":{"value":"5.6.7.8","cn":"DE","as_name":"Hetzner"},
				"decisions":[{"id":9,"type":"ban","scope":"Ip","value":"5.6.7.8","origin":"crowdsec","duration":"3h59m"}]}]`))
		case r.URL.Path == "/v1/alerts" && r.Method == http.MethodPost:
			var alerts []map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&alerts); err != nil || len(alerts) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`["11"]`))
		case r.URL.Path == "/v1/decisions" && r.Method == http.MethodDelete:
			_, _ = w.Write([]byte(`{"nbDeleted":"2"}`))
		case strings.HasPrefix(r.URL.Path, "/v1/decisions/") && r.Method == http.MethodDelete:
			_, _ = w.Write([]byte(`{"nbDeleted":"1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestSetVersionUserAgent(t *testing.T) {
	defer SetVersion("dev")
	SetVersion("v2026.12.11.1411")
	if userAgent != "cmddy/v2026.12.11.1411" {
		t.Errorf("user agent %q", userAgent)
	}
	SetVersion(" feature/x ")
	if userAgent != "cmddy/feature-x" {
		t.Errorf("slash in version must not break the user agent: %q", userAgent)
	}
	SetVersion("")
	if userAgent != "cmddy/dev" {
		t.Errorf("empty version: %q", userAgent)
	}
}

func TestCrowdSecClient(t *testing.T) {
	srv, calls := fakeLAPI(t)
	ctx := context.Background()
	c := NewCrowdSec(srv.URL, "key", "cc", "pw")
	if b, m, err := c.Ping(ctx); err != nil || !b || !m {
		t.Fatalf("ping %v %v %v", b, m, err)
	}
	d, err := c.Lookup(ctx, "1.2.3.4")
	if err != nil || len(d) != 1 || d[0].Duration != "3h" {
		t.Fatalf("lookup %+v %v", d, err)
	}
	if d, err := c.Lookup(ctx, "9.9.9.9"); err != nil || len(d) != 0 {
		t.Fatalf("lookup none %+v %v", d, err)
	}
	list, err := c.Decisions(ctx, 100)
	if err != nil || len(list) != 1 || list[0].Value != "5.6.7.8" || list[0].Country != "DE" || list[0].Scenario != "crowdsecurity/ssh-bf" {
		t.Fatalf("decisions %+v %v", list, err)
	}
	if err := c.Ban(ctx, "10.9.8.7", "4h", ""); err != nil {
		t.Fatal(err)
	}
	if err := c.Ban(ctx, "bogus", "4h", ""); err == nil {
		t.Fatal("bad IP accepted")
	}
	if err := c.Ban(ctx, "1.1.1.1", "forever", ""); err == nil {
		t.Fatal("bad duration accepted")
	}
	if n, err := c.DeleteIP(ctx, "5.6.7.8"); err != nil || n != 2 {
		t.Fatalf("delete %d %v", n, err)
	}
	if err := c.DeleteDecision(ctx, 9); err != nil {
		t.Fatal(err)
	}
	logins := 0
	for _, call := range *calls {
		if strings.Contains(call, "watchers/login") {
			logins++
		}
	}
	if logins != 1 {
		t.Errorf("token should be reused, logins = %d", logins)
	}

	bad := NewCrowdSec(srv.URL, "wrong", "cc", "nope")
	if _, _, err := bad.Ping(ctx); err == nil || !strings.Contains(err.Error(), "bouncer API key") {
		t.Errorf("expected key error, got %v", err)
	}
	if _, err := NewCrowdSec(srv.URL, "key", "cc", "nope").Decisions(ctx, 10); err == nil || !strings.Contains(err.Error(), "machine") {
		t.Errorf("expected login error, got %v", err)
	}
}
