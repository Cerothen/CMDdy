package handlers

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/Cerothen/CMDdy/internal/middleware"
)

// apiSummaries describes the endpoints whose purpose isn't obvious from the path.
var apiSummaries = map[string]string{
	"POST /api/login":                    "Sign in with username and password (and a two-factor code when turned on). Sets the session cookie.",
	"POST /api/logout":                   "Sign out (ends the session).",
	"GET /api/openapi.json":              "This API description (OpenAPI 3.1).",
	"GET /api/me":                        "The signed-in user (or the token's owner), role and effective permissions.",
	"GET /api/tokens":                    "List your API tokens (admins: ?all=1 for everyone's). Secrets are never shown again.",
	"POST /api/tokens":                   "Create an API token: {name, scopes: {feature: view|edit}, admin, expires_days}. The secret is in the answer only.",
	"DELETE /api/tokens/{id}":            "Revoke an API token.",
	"GET /api/status":                    "Caddy process state, version and configuration status.",
	"GET /api/metrics":                   "Live request counters from Caddy's metrics.",
	"POST /api/caddy/start":              "Start Caddy.",
	"POST /api/caddy/stop":               "Stop Caddy.",
	"POST /api/caddy/reload":             "Generate the Caddyfile from the current settings and apply it (graceful reload).",
	"POST /api/caddy/validate":           "Check the generated Caddyfile with Caddy without applying it.",
	"GET /api/caddy/logs/stream":         "Caddy's log as a server-sent event stream.",
	"GET /api/settings/tunnel/logs":      "The tunnel's log (also written to <data>/logs/cmddy/tunnel.log when its log file is on): ?last=N lines, ?since=RFC3339 for newer lines only.",
	"GET /api/caddyfile/export":          "The complete generated Caddyfile; ?snippets=0 writes CMDdy's shared snippets out in each site block.",
	"GET /api/caddyfile/diff":            "Differences between the generated and the applied Caddyfile.",
	"GET /api/hosts":                     "List hosts (sites) you may see.",
	"POST /api/hosts":                    "Create a host. Body: a host object as returned by GET /api/hosts/{id}.",
	"PUT /api/hosts/{id}":                "Replace a host's settings. Body: a host object as returned by GET.",
	"GET /api/hosts/{id}/preview":        "The Caddyfile lines this host generates.",
	"POST /api/hosts/{id}/maintenance":   "Turn the host's maintenance page on or off: {on}.",
	"GET /api/hosts/{id}/routes":         "List the host's routes (path handlers).",
	"POST /api/hosts/{id}/routes":        "Add a route to the host.",
	"POST /api/hosts/bulk":               "Apply one action to several hosts: {ids, action}.",
	"POST /api/hosts/import":             "Import hosts from a Caddyfile or a bundle.",
	"GET /api/me/dashboard":              "The signed-in user's dashboard: widget layout, widget settings and auto-refresh interval.",
	"PUT /api/me/dashboard":              "Save parts of the signed-in user's dashboard (refresh_ms, widgets, settings per widget).",
	"DELETE /api/me/dashboard":           "Reset the signed-in user's dashboard to the defaults.",
	"GET /api/requests":                  "Search request history (query: host, status, ip, net=public|lan, country=CA or CA-ON or CA-UNK, from, to, limit...).",
	"GET /api/requests/provinces":        "Progress of filling in the provinces of past requests: {running, total, done, filled, cancelled, error}, by unique IP.",
	"POST /api/requests/provinces":       "Look up the province of past requests that have none, in the background (needs a City database).",
	"DELETE /api/requests/provinces":     "Stop filling in provinces; what was filled in stays.",
	"GET /api/geoip/provinces":           "Provinces the City database in use knows, by country code: {edition, ready, provinces}. ready is false while the database is being read.",
	"GET /api/requests/countries":        "Requests and blocked requests per country and province for the same filters as GET /api/requests (dashboard country map).",
	"GET /api/requests/summary":          "Request history totals, top lists and per-country counts (with blocked) for the same filters as GET /api/requests.",
	"GET /api/requests/export":           "Request history as CSV or JSON.",
	"GET /api/tls":                       "ACME / DNS-01 settings (secrets masked).",
	"PUT /api/tls":                       "Save ACME / DNS-01 settings, including acme_profile (classic, tlsserver, shortlived), tls_protocols and on-demand TLS (on_demand, on_demand_interval seconds, on_demand_burst).",
	"GET /api/certs":                     "Certificates in Caddy's storage.",
	"GET /api/certs/in-use":              "Certificates currently served for your hosts, with renewal status.",
	"POST /api/certs/check":              "Check served certificates now (reload Caddy if a renewed one isn't in use yet).",
	"POST /api/certs/renew":              "Re-issue a certificate.",
	"POST /api/custom-certs":             "Import a certificate and private key (PEM) from an external source.",
	"GET /api/client-certs/settings":     "Client certificate settings (enabled, default lifetime in days), the active client CA and whether Caddy has the revocation plugin.",
	"PUT /api/client-certs/settings":     "Turn client certificates on or off and set the default lifetime: {enabled, days}.",
	"POST /api/client-certs/ca":          "Create the client CA, or replace it: {name}. Certificates of a replaced CA are no longer trusted.",
	"GET /api/client-certs/ca.pem":       "Download the client CA certificate (PEM).",
	"POST /api/client-certs":             "Issue a client certificate: {common_name, user_id (null: not linked, 0: the config.yaml admin), days, csr, password}. Without a CSR the answer holds the new key once (PEM and PKCS#12).",
	"POST /api/client-certs/bulk":        "Revoke or delete several client certificates: {action: revoke|delete, ids, reason}.",
	"POST /api/client-certs/{id}/revoke": "Revoke a client certificate: {reason}. Caddy refuses it within a minute, without a reload.",
	"DELETE /api/client-certs/{id}":      "Delete a client certificate that is expired or belongs to a replaced CA.",
	"GET /api/client-certs/{id}/pem":     "Download a client certificate (PEM): admins, or the user it belongs to.",
	"GET /api/me/client-certs":           "The signed-in user's client certificates.",
	"GET /api/hosts/client-cert-options": "Users, groups and valid client certificates a host's Allowed Clients can pick.",
	"DELETE /api/certs":                  "Delete a certificate from Caddy's storage (moved to cert-backups).",
	"POST /api/certs/bulk":               "Bulk action on stored certificates: {action: export|renew|delete, ids} (export returns a zip of .crt files).",
	"GET /api/dns-providers":             "List the configured DNS-01 challenge providers (secrets masked).",
	"POST /api/dns-providers":            "Add a DNS-01 challenge provider.",
	"GET /api/ui-tls":                    "The web UI's own HTTPS certificate.",
	"GET /api/settings":                  "Global settings.",
	"GET /api/updates":                   "CMDdy's update status: running and newest version, install kind and the update check settings.",
	"PUT /api/updates/settings":          "Save the update check: {mode: off|notify|auto, channel: stable|prerelease, interval_hours}.",
	"GET /api/notify":                    "Notification channels (secrets masked), event kinds, the providers with their fields, and history retention.",
	"POST /api/notify/channels":          "Add a notification channel: {name, provider, enabled, config: {field: value}, notes, colour, when: {events, cert_days, repeat_seconds, ban_digest_seconds, spike_errors, spike_percent, cpu_percent, mem_percent, disk_percent, sustain_seconds}}.",
	"PUT /api/notify/channels/{id}":      "Replace a notification channel. Masked secrets are kept.",
	"POST /api/notify/channels/when":     "Change when to notify on several channels: {ids, events: {kind: true|false}, cert_days, ...}; fields left out keep each channel's value.",
	"POST /api/notify/test":              "Send a test message through a channel as given (unsaved edits included).",
	"GET /api/notify/history":            "Sent notifications, newest first: ?channel=ID, ?page=N (25 per page).",
	"PUT /api/notify/retention":          "How long sent notifications are kept: {days}.",
	"GET /api/localdns":                  "Local DNS sync: LAN address settings, servers (secrets masked, with their host selection and schedule), providers, managed records, last results, each server's hostnames to sync, the hosts and the detected LAN IP.",
	"PUT /api/localdns/settings":         "Save the Local DNS LAN address: {ip_mode: auto|manual, ipv4, ipv6}.",
	"POST /api/localdns/servers":         "Add a Local DNS server: {name, provider, enabled, url, config: {field: value}, ipv4, ipv6, notes, host_mode: include|exclude, host_ids, wildcards: [*.example.com], interval_seconds, sync_on_apply}.",
	"PUT /api/localdns/servers/{id}":     "Replace a Local DNS server. Masked secrets are kept.",
	"DELETE /api/localdns/servers/{id}":  "Delete a Local DNS server; ?purge=1 first removes the records CMDdy created on it.",
	"POST /api/localdns/test":            "Sign in to a Local DNS server as given (unsaved edits included) and count its records.",
	"POST /api/localdns/sync":            "Sync now: {id} for one server, or every enabled server.",
	"GET /api/ddns":                      "Dynamic DNS: settings, IP lookups and updaters (secrets masked), their last results, the public IPs, recent IP changes, the DNS hosts available and the web hosts' hostnames (for the record pickers).",
	"PUT /api/ddns/settings":             "Save Dynamic DNS settings: {interval_seconds, drift_hours, cross_check, history_days}.",
	"POST /api/ddns/lookups":             "Add an IP lookup: {name, kind: http|tunnel, family: 4|6, url, method, headers, body, extract: auto|regex|json, pattern, allow_internal, enabled, timeout_seconds}.",
	"PUT /api/ddns/lookups/{id}":         "Replace an IP lookup. Masked header values are kept.",
	"DELETE /api/ddns/lookups/{id}":      "Delete an IP lookup.",
	"POST /api/ddns/lookups/order":       "Set the order IP lookups are tried in: {ids}.",
	"POST /api/ddns/lookups/test":        "Run an IP lookup as given and return {ip, raw, error}.",
	"POST /api/ddns/updaters":            "Add a DDNS updater: {name, enabled, method: libdns|dyndns2|http, dns_provider_id or provider + config, zone, ttl, lookup_id, records: [{name, type}]}.",
	"PUT /api/ddns/updaters/{id}":        "Replace a DDNS updater. Masked secrets are kept.",
	"DELETE /api/ddns/updaters/{id}":     "Delete a DDNS updater (records at the DNS host stay).",
	"POST /api/ddns/updaters/preview":    "Check an updater as given and list the records it would set.",
	"POST /api/ddns/check":               "Look up the public IP now.",
	"POST /api/ddns/update":              "Look up the public IP and send every record again: {id} for one updater.",
	"POST /api/updates/check":            "Check GitHub for a newer CMDdy release now.",
	"POST /api/updates/install":          "Download, verify (SHA256SUMS) and install the newer release (or {tag} to pick one, older = downgrade), then restart CMDdy.",
	"GET /api/updates/releases":          "The 8 most recent CMDdy releases and pre-releases, newest first.",
	"PUT /api/settings":                  "Save global settings.",
	"GET /api/threat/bans":               "Active bans (query: history=1 adds ended bans, host_id limits them to a host, ip to the bans covering an address).",
	"POST /api/threat/bans":              "Ban an IP or CIDR range (203.0.113.0/24, 2001:db8::/48): {ip, host_id, duration, reason}; extend: true with {id} or {ip, host_id} pushes out an active ban (duration 0 = permanent).",
	"POST /api/threat/unban":             "Remove a ban: {ip}.",
	"GET /api/audit":                     "Audit log.",
	"GET /api/backup":                    "Full backup (database and data files) as a download (query: history=1, geoip=1, binaries=1 to include those).",
	"POST /api/backup/upload":            "Upload a full backup (the zip as the body) and list the parts it holds. It is kept for an hour.",
	"DELETE /api/backup/upload/{id}":     "Remove an uploaded backup.",
	"POST /api/backup/restore":           "Replace parts of this installation with those of an uploaded backup: {id, parts, pause}; pause: true leaves tunnels, Local DNS and Dynamic DNS turned off.",
	"POST /api/snapshots/{name}/restore": "Restore a saved configuration.",
	"GET /api/dashboard/stats":           "Dashboard statistics.",
	"GET /api/dashboard/integrations":    "Dashboard summary of Local DNS servers, Dynamic DNS (public IP, history, updaters) and recent notifications. Admin only.",
	"GET /api/stats":                     "Statistics for other tools (query: scope=all|global|hosts, host, types). Also accepts the global read-only statistics key.",
	"GET /api/opnsense/localdns":         "Which of this firewall's DNS services Local DNS has. Only for the CMDdy page in OPNsense, with its own key.",
	"POST /api/opnsense/localdns":        "Add a DNS service of this firewall to Local DNS, turned off. Only for the CMDdy page in OPNsense, with its own key.",
	"GET /api/stats/metrics":             "The same statistics in Prometheus text format.",
	"GET /api/stats/live":                "Live traffic samples over a WebSocket (Upgrade: websocket).",
	"GET /api/templates":                 "List templates in the library.",
	"GET /api/templates/export":          "Export templates (?ids=1,2 for some; all when empty) as a JSON file.",
	"POST /api/templates/import":         "Import templates from an export file.",
	"POST /api/templates/{id}/apply":     "Create a host or route from a template, filling its variables.",

	"POST /api/settings/tunnel/setup-key": "While the tunnel is connected with a password: create an SSH key, add it to the login's ~/.ssh/authorized_keys on the server, check it, then switch to key login and drop the stored password.",
}

// AppVersion is the running CMDdy version (set by main).
var AppVersion = "dev"

var pathParamRe = regexp.MustCompile(`\{([a-z_]+)\}`)

// autoSummary makes a short summary from the method and path.
func autoSummary(method, path string) string {
	p := strings.TrimPrefix(path, "/api/")
	p = pathParamRe.ReplaceAllString(p, "")
	parts := []string{}
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			parts = append(parts, strings.ReplaceAll(s, "-", " "))
		}
	}
	thing := strings.Join(parts, " ")
	switch method {
	case "GET":
		return "Get " + thing
	case "POST":
		return "Create or run: " + thing
	case "PUT":
		return "Update " + thing
	case "DELETE":
		return "Delete " + thing
	}
	return method + " " + thing
}

var featureTags = map[string]string{
	"": "Account", "dashboard": "Dashboard", "hosts": "Sites & Routes", "access": "Access Control", "threats": "Threat Blocking",
	"tls": "ACME & DNS-01", "certs": "Certificates", "settings": "Settings", "build": "Build Center",
	"logs": "Logs", "requests": "Request History", "audit": "Audit Log", "caddy": "Caddy control",
}

var openapiOnce struct {
	sync.Mutex
	body map[string]interface{}
}

func (h *Handler) openAPISpec() map[string]interface{} {
	openapiOnce.Lock()
	defer openapiOnce.Unlock()
	if openapiOnce.body != nil {
		return openapiOnce.body
	}
	paths := map[string]map[string]interface{}{}
	tagSet := map[string]bool{}
	routes := append([]apiRoute{}, h.routes...)
	sort.SliceStable(routes, func(i, j int) bool { return routes[i].Path < routes[j].Path })
	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		summary := apiSummaries[key]
		if summary == "" {
			summary = autoSummary(rt.Method, rt.Path)
		}
		feature := featureFor(rt.Path)
		tag := featureTags[feature]
		if rt.Admin {
			tag = "Administration"
		}
		tagSet[tag] = true
		level := "view"
		if rt.Method != "GET" {
			level = "edit"
		}
		op := map[string]interface{}{
			"summary":     summary,
			"operationId": strings.ToLower(rt.Method) + strings.NewReplacer("/api/", "_", "/", "_", "{", "", "}", "", "-", "_", ".", "_").Replace(rt.Path),
			"tags":        []string{tag},
			"responses": map[string]interface{}{
				"200": map[string]interface{}{"description": "OK", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object"}}}},
				"401": map[string]interface{}{"$ref": "#/components/responses/Unauthorized"},
				"403": map[string]interface{}{"$ref": "#/components/responses/Forbidden"},
			},
		}
		var notes []string
		switch {
		case rt.Public:
			op["security"] = []interface{}{}
		case rt.Admin:
			notes = append(notes, "Needs an admin account; a token needs the admin scope.")
		case feature != "":
			notes = append(notes, "Token scope: "+feature+":"+level+".")
		}
		if len(notes) > 0 {
			op["description"] = strings.Join(notes, " ")
		}
		op["x-cmddy-scope"] = map[string]interface{}{"feature": feature, "level": level, "admin": rt.Admin}
		var params []interface{}
		for _, m := range pathParamRe.FindAllStringSubmatch(rt.Path, -1) {
			schema := map[string]interface{}{"type": "string"}
			if m[1] == "id" {
				schema = map[string]interface{}{"type": "integer"}
			}
			params = append(params, map[string]interface{}{"name": m[1], "in": "path", "required": true, "schema": schema})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		if rt.Method == "POST" || rt.Method == "PUT" {
			op["requestBody"] = map[string]interface{}{"required": false, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object"}}}}
		}
		if paths[rt.Path] == nil {
			paths[rt.Path] = map[string]interface{}{}
		}
		paths[rt.Path][strings.ToLower(rt.Method)] = op
	}
	var tags []interface{}
	names := make([]string, 0, len(tagSet))
	for t := range tagSet {
		names = append(names, t)
	}
	sort.Strings(names)
	for _, t := range names {
		tags = append(tags, map[string]interface{}{"name": t})
	}
	errResp := func(d string) map[string]interface{} {
		return map[string]interface{}{"description": d, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}
	}
	openapiOnce.body = map[string]interface{}{
		"openapi": "3.1.0",
		"info": map[string]interface{}{
			"title":   "CMDdy API",
			"version": AppVersion,
			"description": "Everything the CMDdy web UI does goes through this API. Authenticate with a personal API token " +
				"(Account > API tokens) in the header `Authorization: Bearer cmddy_pat_...`. A token acts as its owner, " +
				"limited to its scopes: each feature at view (GET) or edit (changes) level, plus optional admin scope for " +
				"user management, restores and other admin-only endpoints. Tokens can't manage tokens, passkeys or two-factor sign-in. " +
				"Request bodies are the same JSON objects the matching GET returns.",
		},
		"servers": []interface{}{map[string]interface{}{"url": "/"}},
		"tags":    tags,
		"paths":   paths,
		"security": []interface{}{
			map[string]interface{}{"bearerToken": []string{}},
			map[string]interface{}{"sessionCookie": []string{}},
		},
		"components": map[string]interface{}{
			"securitySchemes": map[string]interface{}{
				"bearerToken":   map[string]interface{}{"type": "http", "scheme": "bearer", "description": "Personal API token (cmddy_pat_...)."},
				"sessionCookie": map[string]interface{}{"type": "apiKey", "in": "cookie", "name": "cmddy_session"},
			},
			"schemas": map[string]interface{}{
				"Error": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"error": map[string]interface{}{"type": "string"}}},
			},
			"responses": map[string]interface{}{
				"Unauthorized": errResp("Not signed in, or the token is invalid or expired."),
				"Forbidden":    errResp("Signed in, but the account or the token's scopes don't allow this."),
			},
		},
	}
	return openapiOnce.body
}

func (h *Handler) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.openAPISpec())
}
