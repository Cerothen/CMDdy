package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

func round20Server(t *testing.T) (http.Handler, *http.Cookie) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	h := New(db, auth.New(db, "admin", string(hash)), caddy.NewSupervisor("caddy", "http://localhost:2019", tmp, db),
		caddy.NewMetricsCollector("http://localhost:2019"), caddyfile.New(db, tmp, "http://localhost:2019"),
		plugins.New(db, "go", "xcaddy", "caddy", tmp), audit.New(db))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"admin","password":"secret123"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	return mux, rec.Result().Cookies()[0]
}

func call20(t *testing.T, mux http.Handler, c *http.Cookie, method, path, body string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.AddCookie(c)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func TestHostEndpointTables(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "POST", "/api/hosts", `{"name":"App","hostnames":"app.example.com","type":"reverse_proxy","enabled":true,
		"listeners":[{"enabled":true,"scheme":"http","port":"80"},{"enabled":false,"scheme":"https","port":"443"},{"enabled":true,"scheme":"http","port":"8080"},{"enabled":true,"scheme":"https","port":"8443"}],
		"upstreams":[{"enabled":true,"scheme":"http","host":"10.0.0.1","port":"3000"},{"enabled":true,"scheme":"http","host":"10.0.0.2","port":"3001"},{"enabled":false,"scheme":"http","host":"10.0.0.3","port":"3000"}],
		"load_balance":{"policy":"round_robin","retries":2,"try_duration":"5s"}}`)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, b)
	}
	var hst models.Host
	_ = json.Unmarshal(b, &hst)
	if !hst.Port80 || hst.Port443 || hst.CustomPorts != "http:8080, 8443" {
		t.Errorf("ports: 80=%v 443=%v custom=%q", hst.Port80, hst.Port443, hst.CustomPorts)
	}
	if hst.DestHost != "10.0.0.1,10.0.0.2:3001" || hst.DestPort != "3000" || len(hst.Listeners) != 4 || len(hst.Upstreams) != 3 {
		t.Errorf("upstreams: %q %q %d %d", hst.DestHost, hst.DestPort, len(hst.Listeners), len(hst.Upstreams))
	}
	code, b = call20(t, mux, c, "GET", fmt.Sprintf("/api/hosts/%d/preview", hst.ID), "")
	if code != http.StatusOK {
		t.Fatalf("preview: %d %s", code, b)
	}
	prev := string(b)
	for _, want := range []string{"http://app.example.com:8080", "https://app.example.com:8443", "lb_policy round_robin", "lb_retries 2", "lb_try_duration 5s", "http://10.0.0.2:3001"} {
		if !strings.Contains(prev, want) {
			t.Errorf("preview misses %q:\n%s", want, prev)
		}
	}
	// Mixed upstream schemes are refused.
	code, _ = call20(t, mux, c, "PUT", fmt.Sprintf("/api/hosts/%d", hst.ID), `{"upstreams":[{"enabled":true,"scheme":"http","host":"a"},{"enabled":true,"scheme":"https","host":"b"}]}`)
	if code != http.StatusBadRequest {
		t.Errorf("mixed schemes: %d", code)
	}
	// A client that sets the old fields replaces the tables.
	code, b = call20(t, mux, c, "PUT", fmt.Sprintf("/api/hosts/%d", hst.ID), `{"port_80":false,"port_443":true,"custom_ports":"","dest_host":"10.9.9.9","dest_port":"81"}`)
	if code != http.StatusOK {
		t.Fatalf("legacy update: %d %s", code, b)
	}
	_ = json.Unmarshal(b, &hst)
	if hst.Port80 || !hst.Port443 || hst.DestHost != "10.9.9.9" || len(hst.Listeners) != 0 || len(hst.Upstreams) != 0 {
		t.Errorf("legacy update kept tables: %+v %+v", hst.Listeners, hst.Upstreams)
	}
	// L4: one transport for every port and upstream, from l4_protocol.
	code, b = call20(t, mux, c, "POST", "/api/hosts", `{"name":"SIP","type":"l4","enabled":true,"l4_matcher":"any","l4_protocol":"udp",
		"listeners":[{"enabled":true,"scheme":"tcp+udp","port":"5060","note":"  SIP  signalling "},{"enabled":true,"scheme":"tcp","port":"5061"}],
		"upstreams":[{"enabled":true,"scheme":"tcp","host":"10.0.0.5","port":"5060","note":"PBX"}]}`)
	if code != http.StatusCreated {
		t.Fatalf("l4 create: %d %s", code, b)
	}
	_ = json.Unmarshal(b, &hst)
	if hst.CustomPorts != "udp:5060, udp:5061" || hst.L4Protocol != "udp" || hst.DestHost != "udp/10.0.0.5:5060" {
		t.Errorf("l4: %q %q %q", hst.CustomPorts, hst.L4Protocol, hst.DestHost)
	}
	if hst.Listeners[0].Note != "SIP signalling" || hst.Upstreams[0].Note != "PBX" || hst.Upstreams[0].Scheme != "udp" {
		t.Errorf("l4 rows: %+v %+v", hst.Listeners, hst.Upstreams)
	}
	if got := l4Listens(&hst); strings.Join(got, " ") != "udp/:5060 udp/:5061" {
		t.Errorf("l4 listens: %v", got)
	}
	code, b = call20(t, mux, c, "PUT", fmt.Sprintf("/api/hosts/%d", hst.ID), `{"l4_protocol":"both"}`)
	_ = json.Unmarshal(b, &hst)
	if code != http.StatusOK || hst.CustomPorts != "tcp+udp:5060, tcp+udp:5061" || hst.DestHost != "10.0.0.5" {
		t.Errorf("l4 both: %d %q %q", code, hst.CustomPorts, hst.DestHost)
	}
	// Notes are limited to 128 characters.
	code, _ = call20(t, mux, c, "PUT", fmt.Sprintf("/api/hosts/%d", hst.ID), `{"listeners":[{"enabled":true,"port":"5060","note":"`+strings.Repeat("x", 129)+`"}]}`)
	if code != http.StatusBadRequest {
		t.Errorf("long note: %d", code)
	}
}

func l4Listens(h *models.Host) []string { return caddyfile.L4ListensForTest(h, "80", "443") }

func TestBuiltinAppTemplates(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "GET", "/api/templates", "")
	if code != http.StatusOK {
		t.Fatalf("list: %d", code)
	}
	var d struct{ Templates []models.Template }
	_ = json.Unmarshal(b, &d)
	byName := map[string]models.Template{}
	for _, x := range d.Templates {
		byName[x.Name] = x
	}
	if len(d.Templates) < 50 {
		t.Fatalf("only %d templates", len(d.Templates))
	}
	for _, n := range []string{"Jellyfin", "Matrix: Synapse", "RDP (Remote Desktop, L4)", "Reverse proxy"} {
		if _, ok := byName[n]; !ok {
			t.Errorf("missing template %q", n)
		}
	}
	// Every built-in app template creates a valid host.
	for _, x := range d.Templates {
		if x.Kind != "host" || x.ID > -100 {
			continue
		}
		vals := map[string]string{"hostname": fmt.Sprintf("t%d.example.com", -x.ID), "name": fmt.Sprintf("T%d", -x.ID)}
		vb, _ := json.Marshal(map[string]any{"values": vals})
		code, b := call20(t, mux, c, "POST", fmt.Sprintf("/api/templates/%d/apply", x.ID), string(vb))
		if code != http.StatusCreated {
			t.Errorf("%s: %d %s", x.Name, code, b)
			continue
		}
		var r struct {
			Host        models.Host
			RouteErrors []string `json:"route_errors"`
		}
		_ = json.Unmarshal(b, &r)
		if len(r.RouteErrors) > 0 {
			t.Errorf("%s route errors: %v", x.Name, r.RouteErrors)
		}
		if x.Name == "Matrix: Synapse" {
			_, rb := call20(t, mux, c, "GET", fmt.Sprintf("/api/hosts/%d/routes", r.Host.ID), "")
			if !strings.Contains(string(rb), vals["hostname"]+":443") {
				t.Errorf("matrix routes lack the hostname: %s", rb)
			}
		}
	}
}

func TestBulkMaintenance(t *testing.T) {
	mux, c := round20Server(t)
	_, b := call20(t, mux, c, "POST", "/api/hosts", `{"name":"A","hostnames":"a.example.com","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"80"}`)
	var hst models.Host
	_ = json.Unmarshal(b, &hst)
	code, b := call20(t, mux, c, "POST", "/api/hosts/bulk", fmt.Sprintf(`{"ids":[%d],"action":"maint_on"}`, hst.ID))
	if code != http.StatusOK || !strings.Contains(string(b), `"changed":1`) || !strings.Contains(string(b), `"needs_apply":1`) {
		t.Fatalf("maint_on: %d %s", code, b)
	}
	code, b = call20(t, mux, c, "POST", "/api/hosts/bulk", fmt.Sprintf(`{"ids":[%d],"action":"maint_off"}`, hst.ID))
	if code != http.StatusOK || !strings.Contains(string(b), `"changed":1`) {
		t.Fatalf("maint_off: %d %s", code, b)
	}
	_, b = call20(t, mux, c, "GET", fmt.Sprintf("/api/hosts/%d", hst.ID), "")
	if strings.Contains(string(b), `"on":true`) {
		t.Errorf("still on: %s", b)
	}
}
