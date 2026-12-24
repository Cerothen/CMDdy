package plugins

import (
	"strings"
	"testing"
)

const conflictGraph = `caddy github.com/caddyserver/caddy/v2@v2.11.9
caddy github.com/corazawaf/coraza-caddy/v2@v2.7.1
caddy github.com/hslatman/caddy-crowdsec-bouncer@v0.15.2
caddy github.com/greenpau/caddy-security@v1.8.1
caddy github.com/corazawaf/coraza/v3@v3.8.2
caddy github.com/kaptinlin/jsonschema@v0.7.7
github.com/corazawaf/coraza-caddy/v2@v2.7.1 github.com/caddyserver/caddy/v2@v2.11.9
github.com/corazawaf/coraza-caddy/v2@v2.7.1 github.com/corazawaf/coraza/v3@v3.8.2
github.com/corazawaf/coraza/v3@v3.8.2 github.com/kaptinlin/jsonschema@v0.4.6
github.com/greenpau/caddy-security@v1.8.1 github.com/caddyserver/caddy/v2@v2.11.9
github.com/hslatman/caddy-crowdsec-bouncer@v0.15.2 github.com/crowdsecurity/crowdsec@v1.8.1
github.com/crowdsecurity/crowdsec@v1.8.1 github.com/kaptinlin/jsonschema@v0.7.7
github.com/crowdsecurity/crowdsec@v1.8.1 github.com/corazawaf/coraza/v3@v3.7.0
`

const conflictLog = `2026/12/24 15:56:04 [INFO] exec (timeout=0s): go build -o caddy
# github.com/corazawaf/coraza/v3/internal/operators
../../gopath/pkg/mod/github.com/corazawaf/coraza/v3@v3.8.2/internal/operators/validate_schema.go:175:27: schema.GetUnresolvedReferenceURIs undefined (type *jsonschema.Schema has no field or method GetUnresolvedReferenceURIs)
2026/12/24 15:56:12 [FATAL] exit status 1
`

func TestDiagnoseBuild(t *testing.T) {
	coraza, crowdsec, security := "github.com/corazawaf/coraza-caddy/v2", "github.com/hslatman/caddy-crowdsec-bouncer/http", "github.com/greenpau/caddy-security"
	caddyNewer := strings.ReplaceAll(conflictGraph, "crowdsecurity/crowdsec@v1.8.1 github.com/kaptinlin", "nobody/x@v1.0.0 github.com/kaptinlin") +
		"github.com/caddyserver/caddy/v2@v2.11.9 github.com/kaptinlin/jsonschema@v0.7.7\n"
	fatal := "\n2026/12/24 15:56:12 [FATAL] exit status 1\n"
	for name, c := range map[string]struct {
		log, graph string
		modules    []string
		want       []string
		not        string
	}{
		"two plugins": {conflictLog, conflictGraph, []string{security, coraza, crowdsec, "github.com/hslatman/caddy-crowdsec-bouncer/layer4"},
			[]string{"Coraza WAF and CrowdSec can't be built together", "CrowdSec needs jsonschema v0.7.7", "Coraza WAF was made for v0.4.6"}, "caddy-security"},
		"plugin and Caddy": {conflictLog, caddyNewer, []string{security, coraza}, []string{"Coraza WAF doesn't work with Caddy v2.11.9 yet"}, "caddy-security"},
		"no module graph":  {conflictLog, "", []string{coraza, crowdsec}, []string{"can't be built with the current versions"}, "CrowdSec"},
		"escaped path": {"/x/pkg/mod/github.com/!javex/caddy-fail2ban@v0.1.0/a.go:1:2: undefined: foo" + fatal, "", []string{"github.com/Javex/caddy-fail2ban@main"},
			[]string{"fail2ban can't be built"}, "!"},
		"disk":   {"write /x: no space left on device" + fatal, "", nil, []string{"The disk is full", "/data/build"}, ""},
		"memory": {"net/http: /go/pkg/tool/compile: signal: killed" + fatal, "", nil, []string{"ran out of memory"}, ""},
		"conflict after a low-memory retry": {"x: signal: killed\nRetrying in low-memory mode: ...\n" + conflictLog, conflictGraph, []string{coraza, crowdsec},
			[]string{"can't be built together"}, "memory"},
		"offline": {`go: github.com/a/b@v1.0.0: Get "https://proxy.golang.org/x": dial tcp: lookup proxy.golang.org: no such host` + fatal, "", nil, []string{"could not reach the internet"}, ""},
		"no such version": {"go: github.com/caddy-dns/cloudflare@v9.9.9: invalid version: unknown revision v9.9.9" + fatal, "", []string{"github.com/caddy-dns/cloudflare@v9.9.9"},
			[]string{"Cloudflare DNS v9.9.9 could not be downloaded"}, ""},
		"no such plugin": {`go: module github.com/caddy-dns/nosuch: git ls-remote -q https://github.com/caddy-dns/nosuch in /x: exec: "git": executable file not found in $PATH` + fatal, "",
			[]string{"github.com/caddy-dns/nosuch"}, []string{"github.com/caddy-dns/nosuch could not be downloaded"}, ""},
		"pinned too low": {"go: github.com/hslatman/caddy-crowdsec-bouncer@v0.15.2 requires github.com/a/b@v0.7.7, but v0.6.10 is requested" + fatal, "", []string{crowdsec},
			[]string{"CrowdSec v0.15.2 needs github.com/a/b v0.7.7"}, ""},
		"missing package": {"go: caddy imports\n\tgithub.com/hslatman/caddy-crowdsec-bouncer/http imports\n\tgithub.com/x/y: cannot find module providing package github.com/x/y" + fatal, "",
			[]string{crowdsec}, []string{"CrowdSec can't be built: it needs github.com/x/y"}, ""},
		"anything else": {"go: downloading a v1\nsomething odd happened" + fatal, "", nil, []string{"something odd happened"}, "downloading"},
	} {
		e := diagnoseBuild(c.log, c.graph, c.modules, "/data/build")
		if e == nil || len(e.Lines) == 0 {
			t.Errorf("%s: no diagnosis (%v)", name, e)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(e.Reason, w) {
				t.Errorf("%s: %q lacks %q", name, e.Reason, w)
			}
		}
		if c.not != "" && strings.Contains(e.Reason, c.not) {
			t.Errorf("%s: %q names %q", name, e.Reason, c.not)
		}
	}
	if e := diagnoseBuild("2026/12/24 15:56:12 [INFO] Building Caddy\n", "", nil, ""); e != nil {
		t.Errorf("a log without an error: %v", e)
	}
}
