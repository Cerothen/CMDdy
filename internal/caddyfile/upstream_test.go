package caddyfile

import (
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Caddy rejects http:// on port 443 and https:// on port 80, so such upstreams are
// written without a scheme (with TLS turned on by the transport for HTTPS on 80).
func TestReverseProxySchemePortClash(t *testing.T) {
	g := &Generator{}
	ph := models.ProxyHeaders{XForwardedFor: true, XForwardedProto: true, XForwardedHost: true, TLSInsecureSkipVerify: true}
	cases := []struct {
		scheme, host, port string
		want, not          []string
	}{
		{"http", "10.20.20.3", "443", []string{"reverse_proxy 10.20.20.3:443\n"}, []string{"http://", "transport"}},
		{"http", "10.0.0.1,10.0.0.2:443", "8080", []string{"reverse_proxy 10.0.0.1:8080 10.0.0.2:443"}, []string{"http://"}},
		{"https", "10.0.0.5", "80", []string{"reverse_proxy 10.0.0.5:80 {", "\ttls\n", "tls_insecure_skip_verify"}, []string{"https://"}},
		{"https", "10.0.0.5", "8443", []string{"reverse_proxy https://10.0.0.5:8443 {", "tls_insecure_skip_verify"}, []string{"\ttls\n"}},
		{"http", "10.0.0.5", "8080", []string{"reverse_proxy http://10.0.0.5:8080\n"}, nil},
	}
	for _, c := range cases {
		var b strings.Builder
		g.writeReverseProxyFull(&b, c.scheme, c.host, c.port, false, ph, "", "", "", nil, nil)
		out := b.String()
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s %s:%s: missing %q in\n%s", c.scheme, c.host, c.port, w, out)
			}
		}
		for _, n := range c.not {
			if strings.Contains(out, n) {
				t.Errorf("%s %s:%s: unexpected %q in\n%s", c.scheme, c.host, c.port, n, out)
			}
		}
		// Caddy sends these itself and warns about a header_up for them.
		for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"} {
			if strings.Contains(out, h) {
				t.Errorf("unexpected header_up %s in\n%s", h, out)
			}
		}
	}
}

// Unticked X-Forwarded-For/-Proto/-Host switches remove the headers Caddy adds itself.
func TestReverseProxyRemovesUncheckedForwardedHeaders(t *testing.T) {
	g := &Generator{}
	var b strings.Builder
	g.writeReverseProxyFull(&b, "http", "10.0.0.5", "8080", false, models.ProxyHeaders{XForwardedProto: true}, "", "", "", nil, nil)
	out := b.String()
	for _, w := range []string{"reverse_proxy http://10.0.0.5:8080 {", "\theader_up -X-Forwarded-For\n", "\theader_up -X-Forwarded-Host\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
	if strings.Contains(out, "X-Forwarded-Proto") {
		t.Errorf("ticked X-Forwarded-Proto must not be written:\n%s", out)
	}
}
