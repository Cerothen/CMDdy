package localdns

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestUniFiAPIKeyOnUniFiOS(t *testing.T) {
	const path = "/proxy/network/v2/api/site/default/static-dns"
	srv, l := fake(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.Header.Get("X-Api-Key") != "K" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == path && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `[{"_id":"1","key":"a.lan","record_type":"A","value":"10.0.0.1","enabled":true},
				{"_id":"2","key":"b.lan","record_type":"CNAME","value":"a.lan"},{"_id":"3","key":"c.lan","record_type":"AAAA","value":"fd00::1"}]`)
		case r.URL.Path == path && r.Method == http.MethodPost:
			_, _ = io.WriteString(w, `{"_id":"9","key":"d.lan","record_type":"A","value":"10.0.0.4"}`)
		case r.URL.Path == path+"/1" && r.Method == http.MethodDelete:
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := client(t, "unifi", srv.URL, map[string]string{"api_key": "K"})
	ctx := context.Background()
	recs, err := c.List(ctx, nil)
	if err != nil || len(recs) != 2 || recs[0] != (Record{Host: "a.lan", Type: "A", Value: "10.0.0.1", ID: "1"}) || recs[1].Type != "AAAA" {
		t.Fatalf("%v %v", recs, err)
	}
	if id, err := c.Add(ctx, Record{Host: "d.lan", Type: "A", Value: "10.0.0.4"}); err != nil || id != "9" {
		t.Fatalf("%q %v", id, err)
	}
	if err := c.Delete(ctx, recs[0]); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, Record{Host: "gone.lan", ID: "404"}); err != nil {
		t.Fatalf("missing record: %v", err)
	}
	c.Close(ctx)
	if !l.has(`POST `+path+` {"key":"d.lan","record_type":"A","value":"10.0.0.4","enabled":true,"ttl":0}`) || l.has("/api/auth/logout") {
		t.Fatalf("requests %v", l.reqs)
	}
	if _, err := client(t, "unifi", srv.URL, map[string]string{"api_key": "x"}).List(ctx, nil); err == nil || !strings.Contains(err.Error(), "API key") {
		t.Fatalf("wrong key: %v", err)
	}
	// Only the fields of the chosen sign-in are required.
	missing := models.LocalDNSServer{Provider: "unifi", URL: srv.URL, Config: map[string]string{"username": "admin"}}
	if err := Validate(&missing); err == nil || !strings.Contains(err.Error(), "API Key") {
		t.Fatalf("missing key: %v", err)
	}
	pw := models.LocalDNSServer{Provider: "unifi", URL: srv.URL, Config: map[string]string{"auth": "password", "username": "admin", "password": "pw"}}
	if err := Validate(&pw); err != nil {
		t.Fatalf("password sign-in needs no key: %v", err)
	}
}

func TestUniFiPasswordOnNetworkServer(t *testing.T) {
	const path = "/v2/api/site/home/static-dns"
	srv, l := fake(t, func(w http.ResponseWriter, r *http.Request, body string) {
		switch {
		case r.URL.Path == "/api/login":
			if !strings.Contains(body, `"password":"pw"`) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "unifises", Value: "S", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: "C", Path: "/"})
		case r.URL.Path == "/api/auth/login":
			w.WriteHeader(http.StatusNotFound)
		case r.Header.Get("Cookie") == "" || !strings.Contains(r.Header.Get("Cookie"), "unifises=S"):
			w.WriteHeader(http.StatusUnauthorized)
		case r.Method != http.MethodGet && r.Header.Get("X-Csrf-Token") != "C":
			w.WriteHeader(http.StatusForbidden)
		case r.URL.Path == path && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `[]`)
		case r.URL.Path == path && r.Method == http.MethodPost:
			_, _ = io.WriteString(w, `{"_id":"7"}`)
		case r.URL.Path == "/api/logout":
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	cfg := map[string]string{"auth": "password", "username": "admin", "password": "pw", "site": "home"}
	c := client(t, "unifi", srv.URL, cfg)
	ctx := context.Background()
	if recs, err := c.List(ctx, nil); err != nil || len(recs) != 0 {
		t.Fatalf("%v %v", recs, err)
	}
	if id, err := c.Add(ctx, Record{Host: "a.lan", Type: "AAAA", Value: "fd00::2"}); err != nil || id != "7" {
		t.Fatalf("%q %v", id, err)
	}
	c.Close(ctx)
	if !l.has("POST /api/logout") {
		t.Fatalf("requests %v", l.reqs)
	}
	cfg["password"] = "bad"
	if _, err := client(t, "unifi", srv.URL, cfg).List(ctx, nil); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestUniFiPasswordOnUniFiOS(t *testing.T) {
	srv, l := fake(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		switch {
		case r.URL.Path == "/api/auth/login":
			w.Header().Set("X-Csrf-Token", "OS")
			http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "T", Path: "/"})
		case !strings.Contains(r.Header.Get("Cookie"), "TOKEN=T") || r.Header.Get("X-Csrf-Token") != "OS":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/proxy/network/v2/api/site/default/static-dns":
			_, _ = io.WriteString(w, `[{"_id":"1","key":"A.lan","record_type":"A","value":"10.0.0.1"}]`)
		}
	})
	c := client(t, "unifi", srv.URL, map[string]string{"auth": "password", "username": "admin", "password": "pw"})
	ctx := context.Background()
	if recs, err := c.List(ctx, nil); err != nil || len(recs) != 1 || recs[0].Host != "a.lan" {
		t.Fatalf("%v %v", recs, err)
	}
	c.Close(ctx)
	if !l.has("POST /api/auth/logout") {
		t.Fatalf("requests %v", l.reqs)
	}
}

func TestOpenWrt(t *testing.T) {
	srv, l := fake(t, func(w http.ResponseWriter, r *http.Request, body string) {
		if r.URL.Path != "/ubus" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch {
		case strings.Contains(body, `"session","login"`):
			if !strings.Contains(body, `"password":"pw"`) || !strings.Contains(body, `"username":"root"`) {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":[6]}`)
				return
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":[0,{"ubus_rpc_session":"S1"}]}`)
		case !strings.Contains(body, `"S1"`):
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"Access denied"}}`)
		case strings.Contains(body, `"uci","get"`):
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":[0,{"values":{
				"cfg02":{".type":"domain","name":"B.lan","ip":"fd00::1"},
				"cfg01":{".type":"domain","name":"a.lan","ip":"10.0.0.1"},
				"cfg03":{".type":"domain","name":"c.lan"}}}]}`)
		case strings.Contains(body, `"uci","add"`):
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":[0,{"section":"cfg09"}]}`)
		case strings.Contains(body, `"section":"gone"`):
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":[4]}`)
		default:
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":[0]}`)
		}
	})
	c := client(t, "openwrt", srv.URL, map[string]string{"password": "pw"})
	ctx := context.Background()
	recs, err := c.List(ctx, nil)
	if err != nil || len(recs) != 2 || recs[0] != (Record{Host: "a.lan", Type: "A", Value: "10.0.0.1", ID: "cfg01"}) || recs[1].Host != "b.lan" || recs[1].Type != "AAAA" {
		t.Fatalf("%v %v", recs, err)
	}
	if id, err := c.Add(ctx, Record{Host: "d.lan", Type: "A", Value: "10.0.0.4"}); err != nil || id != "cfg09" {
		t.Fatalf("%q %v", id, err)
	}
	if err := c.Delete(ctx, recs[0]); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, Record{Host: "x.lan", ID: "gone"}); err != nil {
		t.Fatalf("missing section: %v", err)
	}
	if err := c.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	c.Close(ctx)
	for _, want := range []string{`"values":{"ip":"10.0.0.4","name":"d.lan"}`, `"uci","delete",{"config":"dhcp","section":"cfg01"}`,
		`"uci","commit",{"config":"dhcp"}`, `"session","destroy"`} {
		if !l.has(want) {
			t.Fatalf("missing %s in %v", want, l.reqs)
		}
	}
	if _, err := client(t, "openwrt", srv.URL, map[string]string{"password": "bad"}).List(ctx, nil); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := client(t, "openwrt", srv.URL+"/nope", map[string]string{"password": "pw"}).List(ctx, nil); err == nil || !strings.Contains(err.Error(), "LuCI") {
		t.Fatalf("no ubus: %v", err)
	}
}

// Wildcards live in dnsmasq's address list; entries someone else made stay.
func TestOpenWrtWildcards(t *testing.T) {
	list := []any{"/other.lan/10.0.0.9"}
	srv, _ := fake(t, func(w http.ResponseWriter, _ *http.Request, body string) {
		var req struct {
			Params []json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal([]byte(body), &req)
		var method string
		var args struct {
			Type, Section, Option string
			Values                map[string]any
		}
		_ = json.Unmarshal(req.Params[2], &method)
		_ = json.Unmarshal(req.Params[3], &args)
		res := map[string]any{}
		switch {
		case method == "login":
			res["ubus_rpc_session"] = "S1"
		case method == "get" && args.Type == "dnsmasq":
			main := map[string]any{".index": 0, "domain": "lan"}
			if list != nil {
				main["address"] = list
			}
			res["values"] = map[string]any{"cfg02": map[string]any{".index": 5}, "cfg01": main}
		case method == "set" && args.Section == "cfg01":
			list = args.Values["address"].([]any)
		case method == "delete" && args.Section == "cfg01" && args.Option == "address":
			list = nil
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{0, res}})
	})
	c := client(t, "openwrt", srv.URL, map[string]string{"username": "root", "password": "pw"})
	ctx := context.Background()
	rec := Record{Host: "*.example.com", Type: "A", Value: "10.0.0.1"}
	id, err := c.Add(ctx, rec)
	if err != nil || len(list) != 2 || list[1] != "/example.com/10.0.0.1" {
		t.Fatalf("%v %v", list, err)
	}
	rec.ID = id
	recs, err := c.List(ctx, nil)
	if err != nil || len(recs) != 2 || recs[1] != rec {
		t.Fatalf("%v %v", recs, err)
	}
	if err := c.Delete(ctx, rec); err != nil || len(list) != 1 || list[0] != "/other.lan/10.0.0.9" {
		t.Fatalf("%v %v", list, err)
	}
	if err := c.Delete(ctx, recs[0]); err != nil || list != nil {
		t.Fatalf("last entry: %v %v", list, err)
	}
}
