package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// An L4 host that would match every connection on a port the HTTP sites use is refused.
func TestL4CatchAllOnSharedPortRefused(t *testing.T) {
	mux, c := round20Server(t)
	if code, b := call20(t, mux, c, "POST", "/api/hosts", `{"name":"web","hostnames":"web.example.com","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"80","port_80":true,"port_443":true}`); code != http.StatusCreated {
		t.Fatalf("web: %d %s", code, b)
	}
	code, b := call20(t, mux, c, "POST", "/api/hosts", `{"name":"all","type":"l4","l4_matcher":"any","dest_host":"10.0.0.1","dest_port":"22","port_80":false,"port_443":true}`)
	if code != http.StatusBadRequest || !strings.Contains(string(b), "443") {
		t.Fatalf("catch-all on 443 accepted: %d %s", code, b)
	}
	code, b = call20(t, mux, c, "POST", "/api/hosts", `{"name":"ssh","type":"l4","l4_matcher":"ssh","dest_host":"10.0.0.1","dest_port":"22","port_80":false,"port_443":true}`)
	if code != http.StatusCreated {
		t.Fatalf("ssh on 443 refused: %d %s", code, b)
	}
	var h models.Host
	_ = json.Unmarshal(b, &h)
	if code, b := call20(t, mux, c, "POST", fmt.Sprintf("/api/hosts/%d/routes", h.ID), `{"type":"l4","l4_matcher":"any","dest_host":"10.0.0.2","dest_port":"80"}`); code != http.StatusBadRequest {
		t.Fatalf("catch-all route accepted: %d %s", code, b)
	}
	if code, b := call20(t, mux, c, "POST", "/api/hosts", `{"name":"own","type":"l4","l4_matcher":"any","dest_host":"10.0.0.1","dest_port":"22","port_80":false,"port_443":false,"custom_ports":"2222"}`); code != http.StatusCreated {
		t.Fatalf("catch-all on own port refused: %d %s", code, b)
	}
}

// New hosts skip upstream TLS verification unless the request turns it off.
func TestNewHostSkipsUpstreamTLSVerifyByDefault(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "POST", "/api/hosts", `{"name":"a","hostnames":"a.example.com","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"443","dest_scheme":"https","port_80":true,"port_443":true}`)
	if code != http.StatusCreated || !strings.Contains(string(b), `"tls_insecure_skip_verify":true`) {
		t.Fatalf("default: %d %s", code, b)
	}
	code, b = call20(t, mux, c, "POST", "/api/hosts", `{"name":"b","hostnames":"b.example.com","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"443","dest_scheme":"https","port_80":true,"port_443":true,"proxy_headers":{"host":true,"tls_insecure_skip_verify":false}}`)
	if code != http.StatusCreated || strings.Contains(string(b), `"tls_insecure_skip_verify":true`) {
		t.Fatalf("explicit off: %d %s", code, b)
	}
}
