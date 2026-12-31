package importer

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `{
	email ops@example.com
}

(common) {
	encode gzip
}

app.example.com, www.app.example.com {
	encode zstd gzip
	reverse_proxy 192.168.1.20:8080 192.168.1.21:8080 {
		header_up Host {upstream_hostport}
	}
	handle_path /api/* {
		reverse_proxy http://10.0.0.5:9000
	}
}

files.example.com {
	root * /srv/files
	file_server browse
	tls internal
}

http://legacy.local:8081 {
	reverse_proxy https://10.0.0.9
}

odd.example.com {
	import common
	@blocked path /admin*
	respond @blocked 403
	reverse_proxy 127.0.0.1:3000
}
`

func TestParseCaddyfile(t *testing.T) {
	c, warns, err := ParseCaddyfile(sample)
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 4 {
		t.Fatalf("want 4 hosts, got %d", len(c))
	}
	if len(warns) == 0 {
		t.Errorf("global options block should be reported")
	}
	a := c[0].Host
	if a.Type != "reverse_proxy" || a.DestHost != "192.168.1.20,192.168.1.21" || a.DestPort != "8080" || a.ProxyHeaders.HostValue != "{upstream_hostport}" {
		t.Errorf("app: %+v", a)
	}
	if a.Hostnames != "app.example.com\nwww.app.example.com" {
		t.Errorf("hostnames %q", a.Hostnames)
	}
	if len(c[0].Routes) != 1 || c[0].Routes[0].PathMatcher != "/api/*" || c[0].Routes[0].StripPrefix != "/api" || c[0].Routes[0].DestPort != "9000" {
		t.Errorf("routes %+v", c[0].Routes)
	}
	f := c[1].Host
	if f.Type != "static" || f.RootDir != "/srv/files" || !f.BrowseEnabled || f.TLSMode != "internal" {
		t.Errorf("files: %+v", f)
	}
	l := c[2].Host
	if l.TLSMode != "off" || l.Port443 || l.CustomPorts != "8081" || l.DestScheme != "https" || l.DestPort != "443" {
		t.Errorf("legacy: %+v", l)
	}
	o := c[3]
	if o.Host.Type != "custom" || !strings.Contains(o.Host.CustomConfig, "respond @blocked 403") {
		t.Errorf("odd should be custom: %+v", o.Host)
	}
	for _, x := range c {
		if x.Host.Enabled {
			t.Errorf("%s imported enabled", x.Host.Name)
		}
	}
}

// invoke is replaced with the named route's directives, like a snippet's import.
func TestParseCaddyfileNamedRoute(t *testing.T) {
	c, _, err := ParseCaddyfile("&(app) {\n\treverse_proxy 192.168.1.20:8080\n}\n\na.example.com {\n\tinvoke app\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 1 || c[0].Host.Type != "reverse_proxy" || c[0].Host.DestHost != "192.168.1.20" || c[0].Host.DestPort != "8080" {
		t.Fatalf("named route not expanded: %+v", c)
	}
}

func TestParseCaddyfileUnclosed(t *testing.T) {
	if _, _, err := ParseCaddyfile("a.example.com {\n reverse_proxy x:1\n"); err == nil {
		t.Error("unclosed block accepted")
	}
}

const npmJSON = `[{"id":1,"domain_names":["nas.example.com"],"forward_scheme":"https","forward_host":"192.168.1.5","forward_port":5001,
"certificate_id":3,"ssl_forced":1,"hsts_enabled":0,"allow_websocket_upgrade":1,"block_exploits":1,"enabled":1,"advanced_config":"",
"locations":[{"path":"/photo","forward_scheme":"http","forward_host":"192.168.1.6","forward_port":8080,"advanced_config":""}]},
{"id":2,"domain_names":["plain.local"],"forward_scheme":"http","forward_host":"10.0.0.2","forward_port":80,"certificate_id":0,"enabled":0}]`

func TestParseNPMJSON(t *testing.T) {
	c, _, err := ParseNPM([]byte(npmJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 2 {
		t.Fatalf("want 2, got %d", len(c))
	}
	h := c[0].Host
	if h.DestScheme != "https" || h.DestPort != "5001" || !h.ForceHTTPS || !h.WebSocket || h.TLSMode != "global" {
		t.Errorf("nas: %+v", h)
	}
	if len(c[0].Routes) != 1 || c[0].Routes[0].PathMatcher != "/photo/*" {
		t.Errorf("locations: %+v", c[0].Routes)
	}
	if p := c[1].Host; p.TLSMode != "off" || p.Port443 {
		t.Errorf("plain: %+v", p)
	}
}

func TestParseNPMSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "database.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE proxy_host (id INTEGER, is_deleted INTEGER, domain_names TEXT, forward_scheme TEXT, forward_host TEXT, forward_port INTEGER,
			certificate_id INTEGER, ssl_forced INTEGER, hsts_enabled INTEGER, allow_websocket_upgrade INTEGER, block_exploits INTEGER,
			access_list_id INTEGER, enabled INTEGER, advanced_config TEXT, locations TEXT)`,
		`INSERT INTO proxy_host VALUES (1, 0, '["git.example.com"]', 'http', '10.0.0.3', 3000, 0, 0, 0, 1, 0, 0, 1, '', '[]')`,
		`INSERT INTO proxy_host VALUES (2, 1, '["gone.example.com"]', 'http', '10.0.0.4', 80, 0, 0, 0, 0, 0, 0, 1, '', '[]')`,
		`CREATE TABLE redirection_host (id INTEGER, is_deleted INTEGER, domain_names TEXT, forward_domain_name TEXT, forward_scheme TEXT,
			forward_http_code INTEGER, preserve_path INTEGER, certificate_id INTEGER, enabled INTEGER)`,
		`INSERT INTO redirection_host VALUES (1, 0, '["old.example.com"]', 'new.example.com', 'https', 301, 1, 0, 1)`,
		`CREATE TABLE stream (id INTEGER, is_deleted INTEGER, incoming_port INTEGER, forwarding_host TEXT, forwarding_port INTEGER,
			tcp_forwarding INTEGER, udp_forwarding INTEGER, enabled INTEGER)`,
		`INSERT INTO stream VALUES (1, 0, 25565, '10.0.0.7', 25565, 1, 1, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	data, _ := os.ReadFile(path)
	c, _, err := ParseNPM(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 4 { // 1 proxy, 1 redirect, stream tcp+udp
		t.Fatalf("want 4, got %d: %+v", len(c), c)
	}
	if c[0].Host.Hostnames != "git.example.com" || c[0].Host.DestPort != "3000" {
		t.Errorf("proxy: %+v", c[0].Host)
	}
	if c[1].Host.CustomConfig != "redir https://new.example.com{uri} 301" {
		t.Errorf("redirect: %q", c[1].Host.CustomConfig)
	}
	if c[2].Host.Type != "l4" || c[3].Host.L4Protocol != "udp" || c[2].Host.Listeners[0].Port != "25565" {
		t.Errorf("streams: %+v %+v", c[2].Host, c[3].Host)
	}
}

const sample2 = `{
	email ops@example.com
	acme_dns cloudflare {env.CF_TOKEN}
	layer4 {
		:22 {
			@ssh ssh
			route @ssh {
				proxy 10.0.0.2:22
			}
		}
		udp/:51820 {
			route {
				proxy udp/10.0.0.3:51820
			}
		}
	}
}

(hdrs) {
	header X-Frame-Options {args[0]}
}

*.lab.example.com {
	tls {
		dns cloudflare {env.CF_TOKEN}
	}
	@grafana host grafana.lab.example.com
	handle @grafana {
		reverse_proxy 10.0.0.10:3000
	}
	@nas host nas.lab.example.com
	handle @nas {
		reverse_proxy https://10.0.0.11:5001 {
			transport http {
				tls_insecure_skip_verify
			}
		}
	}
	handle {
		abort
	}
}

app.example.com {
	import hdrs DENY
	@lan not remote_ip private_ranges
	abort @lan
	basic_auth /secret/* {
		bob $2a$14$abcdefghijklmnopqrstuuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZa
	}
	@api path /api/* /v2/*
	reverse_proxy @api 10.0.0.20:9000
	handle /static/* {
		root * /srv/static
		file_server
	}
	handle /teapot {
		respond "I'm a teapot" 418
	}
	reverse_proxy 10.0.0.21:80 10.0.0.22:8080 {
		lb_policy round_robin
		lb_retries 2
		header_up X-Custom yes
		header_up -X-Forwarded-Port
	}
}

auth.example.com {
	basic_auth {
		alice JDJhJDE0JGFiY2RlZmdoaWprbG1ub3BxcnN0dXV2d3h5ekFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaYQ==
	}
	reverse_proxy 10.0.0.30:8080
}
`

func TestParseCaddyfileMore(t *testing.T) {
	c, warns, err := ParseCaddyfile(sample2)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Candidate{}
	for _, x := range c {
		byName[x.Host.Name] = x
	}
	if len(warns) < 2 || !strings.Contains(strings.Join(warns, " "), "acme_dns") {
		t.Errorf("warnings: %v", warns)
	}
	ssh := byName["L4 22/tcp"]
	if ssh.Host.Type != "l4" || ssh.Host.L4Matcher != "ssh" || len(ssh.Host.Upstreams) != 1 || ssh.Host.Upstreams[0].Host != "10.0.0.2" {
		t.Errorf("ssh: %+v", ssh.Host)
	}
	wg := byName["L4 51820/udp"]
	if wg.Host.L4Protocol != "udp" || wg.Host.Upstreams[0].Scheme != "udp" {
		t.Errorf("wg: %+v", wg.Host)
	}
	g := byName["grafana.lab.example.com"]
	if g.Host.Type != "reverse_proxy" || g.Host.DestHost != "10.0.0.10" || g.Host.DestPort != "3000" {
		t.Errorf("grafana: %+v", g.Host)
	}
	n := byName["nas.lab.example.com"]
	if n.Host.DestScheme != "https" || !n.Host.ProxyHeaders.TLSInsecureSkipVerify {
		t.Errorf("nas: %+v", n.Host)
	}
	// app is not a custom block: matcher IP filter, path routes, static and custom routes.
	// basic_auth with a path is not supported, so app becomes custom; check that first.
	a := byName["app.example.com"]
	if a.Host.Type != "custom" || !strings.Contains(a.Host.CustomConfig, "X-Frame-Options DENY") || !strings.Contains(a.Host.CustomConfig, "abort @lan") {
		t.Errorf("app custom: %+v", a.Host)
	}
	au := byName["auth.example.com"]
	if au.Host.Type != "reverse_proxy" || au.BasicAuth == nil || !strings.HasPrefix(au.BasicAuth.Users[0].PasswordHash, "$2a$14$") {
		t.Errorf("auth: %+v %+v", au.Host, au.BasicAuth)
	}
}

func TestParseCaddyfileRoutes(t *testing.T) {
	c, _, err := ParseCaddyfile(`app.example.com {
	header X-Frame-Options DENY
	@lan not remote_ip private_ranges
	abort @lan
	@api path /api/* /v2/*
	reverse_proxy @api 10.0.0.20:9000
	handle /static/* {
		root * /srv/static
		file_server
	}
	handle /teapot {
		respond "I'm a teapot" 418
	}
	reverse_proxy 10.0.0.21:80 10.0.0.22:8080 {
		lb_policy round_robin
		lb_retries 2
		header_up X-Custom yes
		header_up -X-Forwarded-Port
	}
}`)
	if err != nil {
		t.Fatal(err)
	}
	h := c[0].Host
	if h.Type != "reverse_proxy" || !h.LANOnly || h.DestHost != "10.0.0.21,10.0.0.22:8080" || h.LoadBalance.Policy != "round_robin" || h.LoadBalance.Retries != 2 {
		t.Fatalf("host: %+v notes %v", h, c[0].Notes)
	}
	if h.ProxyHeaders.Custom != "X-Custom yes" || h.ProxyHeaders.XForwardedPort || h.ProxyHeaders.CustomDown != "X-Frame-Options DENY" {
		t.Errorf("headers: %+v", h.ProxyHeaders)
	}
	var paths []string
	for _, r := range c[0].Routes {
		paths = append(paths, r.PathMatcher+":"+r.Type)
	}
	if strings.Join(paths, " ") != "/api/*:reverse_proxy /v2/*:reverse_proxy /static/*:static /teapot:custom" {
		t.Errorf("routes: %v", paths)
	}
	if c[0].Routes[3].CustomConfig != `respond "I'm a teapot" 418` {
		t.Errorf("custom route: %q", c[0].Routes[3].CustomConfig)
	}
}

func TestParseNPMAccess(t *testing.T) {
	js := `{"proxy_hosts":[{"domain_names":["a.example.com"],"forward_scheme":"http","forward_host":"10.0.0.2/app","forward_port":80,"certificate_id":1,
	"ssl_forced":1,"enabled":1,"access_list_id":4,"advanced_config":"proxy_set_header X-Api-Key secret;\nadd_header X-Robots-Tag \"noindex\";\nclient_max_body_size 0;"}],
	"access_lists":[{"id":4,"name":"Office","clients":[{"address":"192.168.1.0/24","directive":"allow"}],"items":[{"username":"amy","password":"pw1"}]}],
	"certificates":[{"id":1,"provider":"letsencrypt","domain_names":["*.example.com"],"meta":{"dns_challenge":true,"dns_provider":"cloudflare"}}],
	"dead_hosts":[{"domain_names":["gone.example.com"],"certificate_id":0,"enabled":1}]}`
	c, _, err := ParseNPM([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 2 {
		t.Fatalf("want 2, got %d", len(c))
	}
	h := c[0].Host
	if h.DestHost != "10.0.0.2" || h.PrependPrefix != "/app" || h.ProxyHeaders.Custom != "X-Api-Key secret" || h.ProxyHeaders.CustomDown != "X-Robots-Tag noindex" {
		t.Errorf("host: %+v", h)
	}
	if !strings.Contains(h.ImportNotes, "client_max_body_size") || h.Notes != "" {
		t.Errorf("kept config: import %q notes %q", h.ImportNotes, h.Notes)
	}
	if c[0].AccessList == nil || c[0].AccessList.Rules[0].Value != "192.168.1.0/24" || c[0].BasicAuth == nil || c[0].BasicAuth.Users[0].Password != "pw1" {
		t.Errorf("access: %+v %+v", c[0].AccessList, c[0].BasicAuth)
	}
	if !strings.Contains(strings.Join(c[0].Notes, " "), "cloudflare") {
		t.Errorf("notes: %v", c[0].Notes)
	}
	if c[1].Host.CustomConfig != "respond \"Not Found\" 404" {
		t.Errorf("dead: %+v", c[1].Host)
	}
}
