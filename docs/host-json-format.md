# CMDdy host import/export JSON format (reference)

This document describes the `.host.json` file CMDdy produces with **Export host** (`GET /api/hosts/{id}/bundle`) and accepts with **Import host** (`POST /api/hosts/import`). It is written so that an LLM can generate valid files from scratch. Everything here is derived from the code on the `dev` branch (`internal/handlers/hostbundle.go`, `internal/models/*.go`, `internal/handlers/handlers_main.go` `normalizeHost`, `internal/handlers/textcheck.go`, `internal/caddyfile/*`).

---

## 1. Top-level shapes the importer accepts

The upload (max 20 MB) can be any of:

1. **One bundle** (what a single-host export produces):
   ```json
   { "format": "cmddy-host", "version": 1, "host": { ... }, "routes": [ ... ], ... }
   ```
2. **An array of bundles**: `[ {bundle}, {bundle} ]`
3. **A wrapper object** (what the bulk export produces): `{ "format": "cmddy-hosts", "hosts": [ {bundle}, {bundle} ] }`. Only `hosts` is read; the wrapper's `format` is ignored.

Bundles are imported in order. If any bundle fails validation, the request stops with HTTP 400 and the error; bundles before it are already imported.

## 2. Bundle object

| Key | Type | Required | Meaning |
|---|---|---|---|
| `format` | string | **yes** | Must be `"cmddy-host"` (legacy `"caddy-commander-host"` is also accepted). Anything else → "not a CMDdy host export file". |
| `version` | int | yes | `1`. A value > 1 is rejected. `0`/missing is accepted. |
| `exported_at` | string (RFC 3339) | no | Informational. If present it **must** be a valid RFC 3339 timestamp (e.g. `"2026-12-02T03:00:00Z"`), otherwise JSON decoding fails. Omit it when generating. |
| `host` | Host object | **yes** | The host. See §4. |
| `routes` | array of Route | no | Nested routes of the host. See §8. |
| `custom_blocks` | array of CustomBlock | no | Raw Caddyfile lines injected at a line position. See §11. Usually leave empty. |
| `forward_auth_providers` | array of ForwardAuthProvider | no | Every forward-auth provider the host **or any route** references. See §10.1. |
| `basic_auth_groups` | array of BasicAuthGroup | no | Every basic-auth group the host or any route-level access override references. See §10.2. |
| `basic_auth_files` | object `{file_name: content}` | no | Content of password files for `source_type: "file"` groups. See §10.2. |
| `access_lists` | array of AccessList | no | The IP access list the host references (only one is used; see §10.3). |

### General JSON rules

* Field names are snake_case exactly as shown. Unknown keys are ignored. Missing keys take the Go **zero value** (`false`, `0`, `""`, `null`, empty). **The import does not apply the UI's defaults**, so anything you want on (for example `enabled`, `port_443`, the proxy headers) must be set explicitly.
* Timestamps (`created_at`, `updated_at`) are optional; if you include them they must be RFC 3339. Omit them.
* Multi-value text fields are **one value per line** (`"\n"`). Commas are also accepted in most of them (noted per field), but newline is canonical.
* Text that ends up in the Caddyfile is validated: single-token fields (hosts, ports, paths, prefixes) may not contain spaces, quotes, `{`/`}` on their own, or start with `#`; single-line fields may not contain line breaks. Violations fail the import of the host (or skip the route, see §8).

## 3. What the importer does (important for generated files)

For each bundle, in this order:

1. Checks `format` / `version`.
2. Copies `host`, sets `id = 0` (a new id is assigned), forces `pending = true` (the host must be applied before it is live).
3. Runs host validation/normalisation (`normalizeHost`, §4). Any error aborts the whole import with `"<host name>: <error>"`.
4. Checks the importing user may create a host with its `security_tag`.
5. Resolves references (§9): forward-auth providers, basic-auth groups, the access list, caddy-security policy.
6. Renames the host to `"<name> (imported)"`, `"<name> (imported 2)"`, … if a host with the same name (case-insensitive) exists.
7. Sets `sort_order` to the end of the host list (the file's value is ignored).
8. If the host is `enabled`, is not L4, and any of its hostnames is already served by another enabled HTTP host, the imported host is created **disabled** with a warning.
9. If `tls_mode` is `custom` and the cert file is not on disk, adds a warning (host is still created).
10. Creates the host, then each route (§8), then each custom block (§11).

> ⚠️ **Host endpoints are not re-derived on import.** In the UI, saving a host derives `port_80`, `port_443`, `custom_ports`, `dest_scheme`, `dest_host`, `dest_port` from the `listeners` / `upstreams` tables. The import path does **not** do this for the host (it does for routes). The Caddyfile generator reads the derived fields. **You must therefore write both the tables and the matching derived fields**, following the rules in §5. If they disagree, the generated config follows the derived fields while the editor shows the tables.

The response is `201 {"imported": [{"host": {...}, "warnings": ["..."]}]}`.

## 4. Host object

### 4.1 Identity and general

| Field | Type | Default (if omitted) | Allowed / notes |
|---|---|---|---|
| `id` | int | — | Bundle-local only. Ignored for the host (but used by `custom_blocks[].host_id`, §11). Any number, e.g. `1`. |
| `name` | string | — | **Required**, non-empty, single line. Display name. Renamed on conflict. |
| `type` | string | `"reverse_proxy"` (if `""`) | `reverse_proxy`, `static`, `redirect`, `custom`, `l4`. Anything else is an error. `status` marks the status page host: it is exported but refused on import (enable Monitoring & Alerts > Status Page instead), and no other host can become one. `portal` marks a sign-in portal host (Access Control > caddy-security): exported but refused on import, created only by adding a portal. |
| `hostnames` | string | `""` | Domain names, one per line (commas accepted). E.g. `"app.example.com\nwww.app.example.com"`. `http://`/`https://` prefixes and trailing `/` are stripped when generating. Wildcards like `*.example.com` are allowed. Empty = the host binds to bare ports (`:80`, `:443`, …) and matches any name. Not used for `l4` (L4 uses SNI/matchers instead). |
| `enabled` | bool | **false** | Set `true` to have it served. |
| `pending` | bool | forced `true` | Ignored on import. |
| `color` | string | `""` | Hex colour `#rgb`, `#rgba`, `#rrggbb` or `#rrggbbaa` (`#` added if missing). UI only. |
| `notes` | string | `""` | Free text, written as a Caddyfile comment. |
| `import_notes` | string | `""` | What a Caddyfile/NPM import couldn't convert. Leave empty. |
| `security_tag` | string | `""` | Permission tags, one per line, deduplicated case-insensitively. Non-admin users can only create hosts whose tags they hold edit permission for. |
| `sort_order` | int | — | Ignored on import (appended to the end). |

### 4.2 Ports (HTTP hosts) — see §5 for how they relate to `listeners`

| Field | Type | Default | Notes |
|---|---|---|---|
| `listeners` | array of Listener | `[]` | Editor table. `{ "enabled": bool, "scheme": "http"\|"https", "port": "443", "note": "" }`. `port` must be 1–65535. `note` ≤ 128 chars, one line. |
| `port_80` | bool | **false** | Serve plain HTTP on Caddy's main HTTP port (80 unless changed globally). |
| `port_443` | bool | **false** | Serve HTTPS on Caddy's main HTTPS port (443 unless changed globally). |
| `custom_ports` | string | `""` | Extra ports, comma/space/newline separated. `"8443"` = HTTPS on 8443, `"http:8080"` = plain HTTP on 8080. For L4: `"tcp:5432"`, `"udp:51820"`, `"tcp+udp:53"`. |
| `force_https` | bool | false | Redirect HTTP→HTTPS (also forced when the global setting is on). Ignored when `tls_mode` = `off` or type `l4`. |

Address rules (from `siteAddresses`): with hostnames and TLS on, `port_443` → `https://name`; `port_80` (and not force-HTTPS) → `http://name`; each custom port → `scheme://name:port`. If neither `port_80`, `port_443` nor custom ports are set, HTTPS on 443 is used. With `tls_mode: "off"` everything is `http://`.

### 4.3 Target (what the host serves when no route matches)

| Field | Type | Default | Used by | Notes |
|---|---|---|---|---|
| `upstreams` | array of Upstream | `[]` | reverse_proxy, l4 | Editor table: `{ "enabled": bool, "scheme": "http"\|"https"\|"tcp"\|"udp", "host": "10.0.0.5", "port": "8080", "note": "" }`. See §5. |
| `dest_scheme` | string | `"http"` (if `""`) | reverse_proxy | `http` or `https`. All upstreams share one scheme. Plain HTTP to port 443 and HTTPS to port 80 are allowed (CMDdy writes the upstream without a scheme). |
| `dest_host` | string | `""` | reverse_proxy, l4 | Comma-separated upstream addresses (derived, see §5). Empty = the host has no default target (only its routes serve traffic; unmatched requests get Caddy's empty 200 unless the host has access rules). |
| `dest_port` | string | `""` | reverse_proxy, l4 | Default port added to every `dest_host` entry that has no `:port`. |
| `load_balance` | LoadBalance | `{}` | reverse_proxy | See §5.3. |
| `websocket` | bool | false | reverse_proxy | Adds `flush_interval -1` (Caddy proxies upgrades natively). |
| `strip_prefix` | string | `""` | reverse_proxy | Single token, e.g. `/app`. Emits `uri strip_prefix`. |
| `prepend_prefix` | string | `""` | reverse_proxy | Single token. Emits `rewrite * /prefix{uri}` (a leading `/` is added). |
| `proxy_headers` | ProxyHeaders | all false | reverse_proxy | See §6. **Set it explicitly** — omitted means no forwarding headers. |
| `root_dir` | string | `""` | static | Folder to serve (`root * <dir>`), single line. A full path; it may not be, contain or lie inside CMDdy's data folder. |
| `browse_enabled` | bool | false | static | `file_server browse` (directory listing). |
| `redirect_to` | string | `""` | redirect | **Required** for `redirect`. Target URL or path, single token (no spaces or quotes); Caddy placeholders allowed, e.g. `https://example.com{uri}` keeps the path and query. Emits `redir <redirect_to> <redirect_code>`. |
| `redirect_code` | int | `302` (if 0) | redirect | `301`, `302`, `303`, `307` or `308`. Anything else is an error. |
| `custom_config` | string | `""` | custom, l4 | `custom`: raw Caddyfile directives placed inside the site block (multi-line, must have balanced braces). `l4` with `l4_matcher: "custom"`: raw caddy-l4 matcher lines. Only admins may set or change it; an import from a non-admin that carries it is refused. |

### 4.4 TLS

| Field | Type | Default | Notes |
|---|---|---|---|
| `tls_mode` | string | `"global"` (if `""`) | `global` = automatic certificates using the global ACME/DNS/wildcard settings; `internal` (alias `self_signed`) = Caddy's local CA; `custom` = use `tls_cert_file`/`tls_key_file`; `off` = plain HTTP only. |
| `tls_cert_file` | string | `""` | Absolute path on the CMDdy machine. **Required** (with key) when `tls_mode` = `custom`, otherwise the import fails. |
| `tls_key_file` | string | `""` | As above. |
| `tls_protocols` | string | `""` | `""` = inherit the global TLS versions (Certificates & TLS → ACME & DNS-01, Caddy's default unless set there), `default` = Caddy's default (TLS 1.2 and 1.3) whatever the global setting, `tls1.2` (1.2 only), `tls1.3` (1.3 only), `tls1.2-tls1.3`. Other values are refused. |
| `tls_on_demand` | string | `""` | On-demand TLS: `""` = inherit the global setting, `on`, `off`. Ignored when `tls_mode` is `custom` or `off`. The rate limit (interval and burst) is global only. Other values are refused. |
| `hsts_enabled` | bool | false | Adds `Strict-Transport-Security: max-age=31536000` (no includeSubDomains). Forced false for `l4`. |
| `client_auth` | object or omitted | omitted | Client certificate requirement (see below). Omitted on update = unchanged. |

`client_auth` requires a certificate from CMDdy's client CA ([Client certificates](client-certificates.md)). It only takes effect while client certificates are turned on; otherwise it is stored but nothing reaches the Caddyfile. Forced off for `l4`.

| Field | Type | Notes |
|---|---|---|
| `mode` | string | `""` = off, `any` = any valid certificate from the CMDdy client CA, `picked` = only the users, groups and certificates listed below (an empty list refuses everyone). Other values are refused. |
| `users` | int[] | CMDdy user ids on this server; `0` = the `config.yaml` admin. Only used with `picked`. |
| `groups` | int[] | User group ids on this server (their members are allowed). |
| `certs` | int[] | Client certificate ids on this server. |
| `user_names` | string[] | Export only: the usernames of `users`. |
| `group_names` | string[] | Export only: the names of `groups`. |
| `cert_serials` | string[] | Export only: the serial numbers (decimal) of `certs`. |

On import the ids are ignored: `user_names`, `group_names` and `cert_serials` are matched to the users, groups and certificates on the target server, and the ones that don't exist there are dropped. A `picked` host stays `picked`, so it never opens up to every certificate.

Certificates are **not** referenced by id. Imported custom certificates (Certificates page) are used by pointing `tls_cert_file`/`tls_key_file` at their file paths. Wildcard certificates are picked automatically for hostnames that are direct subdomains of a configured wildcard domain; nothing in the host refers to them.

### 4.5 Access control (host level)

Evaluated for every request **before** any route or target, in this order: fail2ban → CrowdSec → LAN-only → IP rule → GeoIP → IP access list → rate limits → maintenance page → backend-down page → authentication (one method). A route with `access_override` replaces this whole set for its own path, and one with `threat_override` replaces fail2ban, CrowdSec and GeoIP (§8.4).

| Field | Type | Default | Notes |
|---|---|---|---|
| `lan_only` | bool | false | Reject (403) clients outside private ranges. |
| `ip_match_type` | string | `""` | `""` (off), `remote_ip` (values are IPs/CIDRs), `remote_ip_list` (values are file paths of IP lists; relative paths resolve in the data dir). Any other value fails. |
| `ip_match_values` | string | `""` | One per line (commas/spaces also split). E.g. `"192.168.1.0/24\n10.8.0.5"`. |
| `ip_match_not` | bool | false | `false` = **allow only** the listed IPs (an empty resolved list denies everyone); `true` = **block** the listed IPs. Denied clients get 403. |
| `geoip_mode` | string | `""` | `""`/`inherit` = use the global country filter; `none` = no filter; `whitelist` (alias `allow`); `blacklist` (alias `deny`). |
| `geoip_countries` | string | `""` | ISO 3166-1 alpha-2 country codes and ISO 3166-2 province codes, comma separated (uppercased on save), e.g. `"US,CA-ON,CA-QC"`. Provinces need a City GeoIP database when applied. |
| `fail2ban_mode` | string | `""` | fail2ban blocking (drop banned clients): `""` = inherit the global **Block Banned IPs on Every Host** setting (`fail2ban_all_hosts`, off by default); `on` = monitor and block; `monitor` = count failed requests and scanners towards a ban, but block nobody; `off` = ignore the host's requests, also for scanner detection. Forced `""` for `l4` (never blocks). |
| `fail2ban_enabled` | bool | — | Read-only on export: whether fail2ban blocking is in effect (`fail2ban_mode` resolved against the global setting). On import, only used when `fail2ban_mode` is missing (older files): `true` becomes `on`, `false` inherits. |
| `fail2ban_file` | string | `""` | `""` = global default ban file. |
| `crowdsec_mode` | string | `""` | CrowdSec bouncer (needs CrowdSec configured globally): `""` = inherit the global **Use CrowdSec on Every Host** setting (`crowdsec_all_hosts`, off by default); `on`; `off`. Works for L4 too. |
| `crowdsec_enabled` | bool | — | Read-only on export: whether the bouncer is in effect (`crowdsec_mode` resolved against the global setting). On import, only used when `crowdsec_mode` is missing (older files): `true` becomes `on`, `false` inherits. |
| `appsec_mode` | string | `""` | CrowdSec AppSec (web application firewall): `""` = inherit the global **Use AppSec on Every Host** setting (`appsec_all_hosts`, off by default); `on`; `off`. HTTP hosts only; routes follow their host. |
| `appsec_enabled` | bool | — | Read-only: whether AppSec is in effect. Ignored on import. |
| `threat` | HostThreat | `{}` | `{ "override_policy": bool, "policy": BanPolicy, "ignore_ips": "IPs/CIDRs per line", "crowdsec_ignore_ips": "IPs/CIDRs per line", "exclude_global_bans": bool }`. Whitelists must be valid IPs/CIDRs. `exclude_global_bans` (default false) drops only this host's own bans, not those that apply to every host; it is ignored unless `fail2ban_mode` is `on`. |
| `threat.policy` | BanPolicy | — | Only validated when `override_policy` is true: `{ "max_retry": 1..1000, "find_time": 10..604800 (s), "ban_time": 0..31536000 (s, 0 = permanent), "status_codes": "401\n403\n4xx", "paths": "/wp-login.php\n/admin*" }`. At least one status code or path is required. |
| `access_list_id` | int or null | null | Reference to an IP access list in `access_lists` (§10.3). `0`/negative = none. |
| `rate_limit` | HostRateLimit | `{}` | `{ "mode": "", "zones": [] }`. `mode`: `""` = global default, `off`, `global` (global zones even if not applied to all), `custom` (only `zones`), `both`. Unknown mode → `""`. See zone format below. |
| `forward_auth_id` | int or null | null | Reference to a provider in `forward_auth_providers` (§10.1). |
| `auth_bypass_paths` | string | `""` | **Deprecated** (no longer in the UI; existing values were turned into `inherit` routes by schema v6). Still honoured if set through the API: paths that skip sign-in, one per line. Prefer an `inherit` route with `access_override` (§8.1, §8.4). |
| `basic_auth_group_id` | int or null | null | Reference to a group in `basic_auth_groups` (§10.2). |
| `security_policy_id` | int or null | null | caddy-security policy id **on the target server** (not in the bundle). Dropped with a warning if no such policy exists there. |

**One sign-in method per host.** Precedence: `forward_auth_id` wins (clears `security_policy_id` and `basic_auth_group_id`), then `security_policy_id`, then `basic_auth_group_id`. For `l4`, forward auth and basic auth are cleared.

**Rate-limit zone** (`rate_limit.zones[]`):

| Field | Type | Notes |
|---|---|---|
| `name` | string | Unique per host (case-insensitive), single token. Defaults to `zone<N>`. |
| `key` | string | `ip`, `client_ip`, `host`, `path`, `header:<Name>`, or a raw Caddy placeholder. |
| `events` | int | > 0. Requests allowed per window per key. |
| `window_sec` | int | > 0. |
| `paths` | string | Only count these paths (one per line); blank = all. |
| `methods` | string | Only these methods, space separated (`"POST PUT"`); blank = all. |
| `shared` | bool | Global zones only. |

### 4.6 Health check (host)

`health` (HostHealth). All zero values mean "use the global health settings" (global default: TCP connect every 30 s, timeout 5 s, down page after 120 s; layer 4 `udp` hosts are off).

| Field | Type | Notes |
|---|---|---|
| `mode` | string | Allowed per host kind (others are rejected on save): HTTP hosts `""`, `http`, `http_passive`, `tcp`, `ping`, `off`; layer 4 TCP hosts `""`, `l4_passive`, `tcp`, `ping`, `off`; layer 4 UDP hosts `""` (= off), `off`, `l4_passive`. `""` = global default (only when the host has a backend; a global `http_passive` becomes `l4_passive` on layer 4 TCP hosts). `http` (HTTP Active) and `http_passive` are run by Caddy in `reverse_proxy`, `l4_passive` by caddy-l4's `proxy`; `tcp` and `ping` are run by CMDdy. |
| `target` | string | `http`: **required** `health_uri`, a path (`/healthz`) or a URL on another address (`https://10.0.0.9:9443/ready`, which adds `health_upstream`). `tcp`/`ping`: `""` = the host's upstream(s), or `host:port` / a host. |
| `expect_status` | string | `http`: `health_status`. `200`, `200-399`, `2xx`, or comma lists like `200,204`. `""` = global (`2xx`). |
| `expect_body` | string | `http`: text the response must contain (not shown in the editor; use the Advanced (Code) tab). |
| `skip_tls_verify` | bool | For HTTPS checks. |
| `interval_sec` | int | `http`/`tcp`/`ping`: `0` = global for that type, otherwise 5–86400. |
| `timeout_sec` | int | `http`/`tcp`/`ping`: `0` = global for that type, otherwise 1–600 (clamped below the interval). |
| `fail_duration` | string | `http_passive`/`l4_passive`: duration a failure counts (`fail_duration`). `""` = global (`30s`). |
| `max_fails` | int | `http_passive`/`l4_passive`: failures before down (`max_fails`), 1–100. `0` = global (`1`). |
| `unhealthy_status` | string | `http_passive`: response codes counted as failures (`unhealthy_status`), e.g. `"5xx"` or `"502 503"`. `""` = global (`5xx`). |
| `down_after_sec` | int | Show the down page after this long; `0` = global; `-1` = never; max 86400. |
| `down_page` | string | `""` = global, `on`, `off`. Not used for `l4`. |

HTTP Active also sends `health_header Host <first domain of the host>` (wildcards are skipped).

### 4.7 Other host sections

| Field | Type | Notes |
|---|---|---|
| `maintenance` | `{ "on": bool, "start": "", "end": "", "message": "", "bypass": "" }` | `on` = maintenance right now. `start`/`end` = schedule, RFC 3339 or `YYYY-MM-DDTHH:MM[:SS]` (server local time); `end` must be after `start`. `bypass` = IPs/CIDRs (one per line) that still reach the site. `message` ≤ 2000 chars. Every web host's Caddyfile holds the maintenance page, so switching it needs no reload. An `enabled` key from older exports is ignored. |
| `status_page` | `{ "include": "", "name": "", "description": "" }` | `include`: `""` (status page default), `show`, `hide`. `name` ≤ 100 chars, `description` ≤ 200. |
| `stats_api` | `{ "mode": "", "types": [] }` | `mode`: `""` (default), `custom`, `off`. `types` (only with `custom`): any of `traffic`, `performance`, `health`, `requests`, `threats`. |
| `request_log` | `{ "mode": "", "categories": [] }` | `mode`: `""` (global), `off`, `custom`. Categories: `permitted`, `client_error`, `server_error`, `auth`, `outage`, `blocked_fail2ban`, `blocked_crowdsec`, `blocked_lan`, `blocked_ip`, `blocked_acl`, `blocked_geoip`, `blocked_ratelimit`, `blocked_other`. |
| `waf` | WAFSettings | `{ "mode": "", "paranoia": 0, "anomaly_threshold": 0, "exclude_rules": "", "directives": "" }`. `mode`: `""`/`inherit`, `off`, `detect` (log only), `block`. `paranoia` 0 (inherit) or 1–4. `anomaly_threshold` 0 (inherit) or 1–1000. `exclude_rules`: CRS ids/ranges, `"942100 920300-920350"`. `directives`: extra SecLang lines, no backticks, ≤ 20000 chars. Needs Coraza in the Caddy build. |

### 4.8 L4-only host fields (`type: "l4"`) — see §12

| Field | Type | Default | Notes |
|---|---|---|---|
| `l4_protocol` | string | `"tcp"` | `tcp`, `udp`, `both` (TCP+UDP). |
| `l4_matcher` | string | `"any"` | `any`, `tls`, `quic`, `http`, `postgres`, `openvpn`, `wireguard`, `dns`, `socks4`, `socks5`, `xmpp`, `winbox`, `proxy_protocol`, `ssh`, `rdp`, `regexp`, `custom`. |
| `l4_sni` | string | `""` | For `tls`/`quic`: SNI names (one per line or comma separated). For `http`: Host names. |
| `l4_alpn` | string | `""` | For `tls`/`quic`: ALPN values, e.g. `h2`. |
| `l4_regex_pattern` | string | `""` | For `regexp`: the pattern (single line). |
| `l4_regex_count` | int | 0 | For `regexp`: bytes to read (0 = default). |
| `l4_proxy_protocol` | string | `""` | `""`, `v1`, `v2`: send a PROXY protocol header to the upstream. |

For `l4` hosts these are forced: `forward_auth_id = null`, `basic_auth_group_id = null`, `force_https = false`, `hsts_enabled = false`, `fail2ban_mode = ""` (fail2ban never applies), `appsec_mode = ""`. GeoIP, access lists, rate limits, WAF and maintenance don't apply to L4; `ip_match_*`, `lan_only` and CrowdSec (`crowdsec_mode`) do (as matcher conditions).

## 5. Listeners, upstreams, load balancing, and the derived fields

### 5.1 Listeners → `port_80`, `port_443`, `custom_ports`

For each **enabled** listener (duplicates ignored):

| HTTP host listener | Derived |
|---|---|
| `{"scheme":"http","port":"80"}` (main HTTP port) | `port_80: true` |
| `{"scheme":"https","port":"443"}` (main HTTPS port) | `port_443: true` |
| `{"scheme":"https","port":"8443"}` | `"8443"` in `custom_ports` |
| `{"scheme":"http","port":"8080"}` | `"http:8080"` in `custom_ports` |

Any scheme other than `http` is treated as `https`. `custom_ports` is the entries joined with `", "`.

For `l4` hosts every listener's scheme is replaced by the host's transport (`tcp`, `udp`, or `tcp+udp` from `l4_protocol`), `port_80`/`port_443` are set **false**, and every port goes to `custom_ports` as `"<transport>:<port>"`, e.g. listener 5432 on a TCP host → `custom_ports: "tcp:5432"`; a `both` host on 53 → `"tcp+udp:53"`.

### 5.2 Upstreams → `dest_scheme`, `dest_host`, `dest_port`

Rows with empty `host` and `port` are ignored. `host` must not contain spaces, commas, `/` or tabs; `port` (optional) must be 1–65535. Disabled rows are kept in the table but not used.

From the **enabled** rows in order:

* `dest_scheme` = the first row's scheme (`http` unless `https`). All enabled rows must have the **same** scheme (Caddy can't mix), otherwise error.
* `dest_port` = the first row's port.
* `dest_host` = comma-joined addresses. A row whose port equals `dest_port` (or is empty) is written without a port; a row with a different port is written `host:port`. IPv6 addresses are bracketed (`[fd00::5]`).
* No enabled rows → `dest_host = ""`, `dest_port = ""`.

Example: rows `10.0.0.11:8080`, `10.0.0.12:8080`, `10.0.0.13:9000` →
`dest_scheme: "http"`, `dest_port: "8080"`, `dest_host: "10.0.0.11,10.0.0.12,10.0.0.13:9000"`.

L4: row schemes are replaced by `tcp` (or `udp` for a UDP host; a `both` host dials TCP). UDP addresses are written `udp/host:port` (always with the port). E.g. UDP upstream `10.0.0.9:51820` → `dest_host: "udp/10.0.0.9:51820"`, `dest_port: "51820"`.

### 5.3 `load_balance`

| Field | Type | Notes |
|---|---|---|
| `policy` | string | `""` = Caddy default (random). One of `random`, `round_robin`, `least_conn`, `first`, `ip_hash`, `client_ip_hash`, `uri_hash`, `header`, `cookie`, `query`, `random_choose`, `weighted_round_robin`. Unknown → error. Only written when there are 2+ upstreams. |
| `policy_arg` | string | Required (one word) for `header`, `cookie`, `query` (the header/cookie/query name); cleared for others. |
| `try_duration` | string | Go duration (`5s`, `1m`): how long to keep trying upstreams. |
| `try_interval` | string | Duration between tries. |
| `retries` | int | 0–100 (`lb_retries`). |
| `fail_duration` | string | Duration: passive health — how long a failure counts. |
| `max_fails` | int | 0–1000: passive health — failures within `fail_duration` before an upstream is marked down. |

Active health checks come from `health` (§4.6); passive health from `fail_duration` + `max_fails`.

## 6. `proxy_headers` (host and route)

| Field | Type | UI default | Emits |
|---|---|---|---|
| `host` | bool | true | `header_up Host <host_value>` |
| `host_value` | string | `"{host}"` | Single token. Empty → `{upstream_hostport}`. Use `{host}` to pass the client's Host, `{upstream_hostport}` for the backend's own. |
| `x_real_ip` | bool | true | `X-Real-IP {remote_host}` |
| `x_forwarded_for` | bool | true | `true`: nothing (Caddy sends `X-Forwarded-For` itself). `false`: `header_up -X-Forwarded-For`. |
| `x_forwarded_proto` | bool | true | `true`: nothing (Caddy sends `X-Forwarded-Proto` itself). `false`: `header_up -X-Forwarded-Proto`. |
| `x_forwarded_host` | bool | true | `true`: nothing (Caddy sends `X-Forwarded-Host` itself). `false`: `header_up -X-Forwarded-Host`. |
| `x_forwarded_port` | bool | true | `X-Forwarded-Port {server_port}` |
| `x_forwarded_prefix` | bool | true | `X-Forwarded-Prefix <strip or prepend prefix>` (only when a prefix exists) |
| `forwarded` | bool | true | RFC 7239 `Forwarded` header |
| `custom` | string | `""` | Extra request headers, one `Header-Name value` per line → `header_up`. |
| `custom_down` | string | `""` | Response headers, one `Header-Name value` per line → `header_down` (prefix the name with `-` to remove one, Caddy syntax). |
| `tls_insecure_skip_verify` | bool | true (hosts), false (routes) | Don't verify the upstream's certificate (only with `https` upstreams). New hosts made in the editor, or with `POST /api/hosts` without this field, start with it on. |
| `stream_close_delay` | string | `""` | Go duration; keeps WebSockets open this long after a reload. |

The import does **not** apply the UI defaults: copy the "UI default" column when you want the normal behaviour.

## 7. Request evaluation order inside a host

All of a host's rules are wrapped in one Caddy `route { }` so they run in listed order:

1. Host access control (§4.5) — applies to **every** route unless that route overrides it.
2. Routes, in `sort_order` order (ties by order in the file). Each route is a `handle <path_matcher> { }` block; `handle` blocks are mutually exclusive, so **the first route whose matcher matches serves the request**. Put specific paths before general ones.
3. The host's own target (`dest_*` / `root_dir` / `custom_config`) as the final catch-all `handle`.

If any route has `access_override` or `threat_override` (or its own WAF settings), the host is rendered "scoped": each route block starts with its own copy of the rules (the host's, or the route's override) and the catch-all block gets the host's rules. The result for the client is the same as above, except that an overriding route uses **only** its own rules.

## 8. Route object

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | int | — | Bundle-local; used only by `custom_blocks[].route_id`. Reset on import. |
| `host_id` | int | — | Ignored (set to the new host). |
| `path_matcher` | string | `""` | Caddy path matcher(s), space/comma separated tokens, e.g. `/api/*`, `/grafana /grafana/*`, `*.php`. May be a named matcher like `@websockets` defined in host custom code (not allowed with `access_override`). Empty + `strip_prefix` → matcher becomes `<strip_prefix>*`. Empty and no prefix → matches everything. |
| `path_regex` | bool | `false` | `path_matcher` is one regular expression (RE2, Caddy's `path_regexp`) matched against the path, e.g. `^/api/v[0-9]+/`. Must compile; ignored for L4 routes. See [Routes](routes.md#regular-expressions). |
| `type` | string | **must set** | `reverse_proxy`, `static`, `redirect`, `custom`, `inherit` (HTTP hosts); `l4` (L4 hosts). An empty type renders an empty handler — always set it. |
| `disabled` | bool | false | Kept but left out of the Caddyfile. |
| `sort_order` | int | 0 | Evaluation order (ascending). Give each route a distinct increasing value. |
| `notes` | string | `""` | Written as comments in the block. ≤ 50 lines, ≤ 4000 chars. |
| `upstreams` | array of Upstream | `[]` | Same as host (§5.2). **For non-L4 routes the importer derives `dest_scheme`/`dest_host`/`dest_port` from this table**, so the table alone is enough. If the table is empty, `dest_*` are used as given. |
| `dest_scheme`, `dest_host`, `dest_port` | string | | As on the host. For `l4` routes set them directly (not derived). |
| `load_balance` | LoadBalance | `{}` | As on the host (§5.3). |
| `websocket` | bool | false | As host. |
| `strip_prefix` | string | `""` | If `path_matcher` is exactly `<strip_prefix>*` or `<strip_prefix>/*` (and the route has no own access rules), the route becomes `handle_path` (prefix stripped before the handler). Otherwise `uri strip_prefix` is emitted inside the handler. |
| `prepend_prefix` | string | `""` | As host. |
| `proxy_headers` | ProxyHeaders | all false | As host (§6). Set explicitly. |
| `root_dir`, `browse_enabled` | | | For `static` routes. |
| `redirect_to`, `redirect_code` | | | For `redirect` routes, as on the host (§4.3). A route `strip_prefix` is applied first, so `{uri}` is the stripped path. |
| `custom_config` | string | `""` | `custom` routes: raw Caddyfile directives inside the `handle`. `l4` routes with matcher `custom`: raw caddy-l4 matcher lines. Admin-only, as for hosts. |
| `forward_auth_id` | int or null | null | Adds forward auth **inside this route**, in addition to whatever the host already enforces. Reference into `forward_auth_providers`. |
| `auth_bypass_paths` | string | `""` | **Deprecated**, not shown in the UI. Paths that skip the route's `forward_auth_id`. |
| `health` | HostHealth | `{}` | Route backend check (`reverse_proxy` routes only). `mode: ""` = Inherit Parent: the route uses the host's check and gets no check of its own. Otherwise `http` (needs `target` as `health_uri`; Host header = the host's first domain), `http_passive`, `tcp`, `ping` or `off`. Same fields/limits as §4.6; `down_page` is ignored (the host's page covers routes). |
| `waf` | WAFSettings | `{}` | Inherits the host's unless set (§4.7). |
| `request_log` | `{ "mode": "", "categories": [] }` | `{}` | The route's own request history choice (HTTP routes). `mode`: `""` (same as the host), `off`, `custom` (only the listed categories, as on the host). Overrides the host's choice, including a host set to `off`. |
| `access_override` | bool | false | Use `access` instead of the host's access control for this route (§8.4). Ignored on disabled and `l4` routes. |
| `threat_override` | bool | false | Use the threat blocking fields of `access` (`geoip_*`, `fail2ban_*`, `crowdsec_enabled`, `threat`) instead of the host's, whether or not `access_override` is set (§8.4). Ignored on disabled and `l4` routes. When the key is missing, it follows `access_override` (older exports). |
| `access` | RouteAccess | `{}` | See §8.4. |
| `l4_protocol`, `l4_matcher`, `l4_sni`, `l4_alpn`, `l4_regex_pattern`, `l4_regex_count`, `l4_proxy_protocol` | | | For `l4` routes, same meaning as on the host (§4.8). Set `l4_protocol` to the host's. |

A route that fails validation is **skipped with a warning**; the host and other routes are still imported.

### 8.1 Route types on HTTP hosts

* `reverse_proxy`: proxy to `upstreams`/`dest_*`.
* `static`: `root * <root_dir>` + `file_server [browse]`.
* `redirect`: `redir <redirect_to> <redirect_code>`.
* `custom`: your Caddyfile directives (`custom_config`), e.g. `respond "OK" 200` or `redir https://example.com{uri} 301`.
* `inherit` ("Inherit from host"): serves the host's own target (its upstreams, static files, custom block or status page), exactly as if the route weren't there. Use it to give a path its own `access`, `waf` or threat settings. Its target fields (`upstreams`, `dest_*`, `root_dir`, `custom_config`, prefixes) are ignored; leave them empty.

### 8.2 Multiple routes

Give each route its own `path_matcher` and an increasing `sort_order`. Matching is first-wins in that order. A route with an empty matcher catches everything and makes later routes and the host target unreachable.

### 8.3 Load-balanced route

Give the route several enabled `upstreams` rows and a `load_balance`. Optionally `health` for active checks.

### 8.4 Route access override (`access`)

When `access_override` is `true`, the route uses these settings **instead of** the host's; anything left empty is off for this route. The threat blocking fields (`geoip_mode`, `geoip_countries`, `fail2ban_enabled`, `fail2ban_file`, `crowdsec_enabled`, `threat`) are chosen separately by `threat_override`: with it `true` they are the route's own, with it `false` they are the host's. `threat_override` alone (without `access_override`) keeps the host's access control and uses only the route's threat blocking. Fields have the same meaning, values and validation as on the host (§4.5):

```
forward_auth_id, auth_bypass_paths, basic_auth_group_id, security_policy_id,
lan_only, ip_match_type, ip_match_not, ip_match_values,
geoip_mode, geoip_countries, fail2ban_enabled, fail2ban_file, crowdsec_enabled,
threat, access_list_id, rate_limit
```

A route's `fail2ban_enabled` and `crowdsec_enabled` are its own on/off choices (routes have no `fail2ban_mode` or `crowdsec_mode`).

Rules: `forward_auth_id` clears `security_policy_id` and `basic_auth_group_id`. `path_matcher` must be a path, not `@named`. `ip_match_type` must be `""`, `remote_ip` or `remote_ip_list`.

Typical uses:
* **IP-restrict one path** on an otherwise open host: `access_override: true`, `access.ip_match_type: "remote_ip"`, `access.ip_match_values: "10.0.0.0/8"`.
* **Make one path public** on a host behind sign-in: a `type: "inherit"` route with `access_override: true` and an `access` without sign-in (copy the host's IP rules you still want). This replaces the old `auth_bypass_paths`.
* **Different sign-in for one path**: `access_override: true`, `access.forward_auth_id: <other provider>`. Remember the override drops the host's IP rules too, so copy any you still want.

On import, if an override references something that can't be mapped on the target server (a basic-auth group not created, an access list other than the host's, a caddy-security policy that doesn't exist there), the reference is removed **and the route is turned off** (`disabled: true`) with a warning, so it never ends up unprotected.

## 9. How references are resolved on import

All `*_id` references inside a bundle point at the `id` of an object **in the same bundle**. The numbers are local keys; pick any positive integers and keep them consistent.

| Reference | Where | Resolution |
|---|---|---|
| `forward_auth_id` | host, route, route `access` | Looks up the provider with that `id` in `forward_auth_providers`. If a provider with the same `name` (case-insensitive) exists on the server **and** has the same `url`, `auth_path` and `trust_headers`, that existing one is used. Otherwise (editors/admins only) a new provider is created, renamed `"<name> (imported)"` if the name is taken. Non-editors: the reference is removed with a warning. A reference with no matching provider in the bundle is set to null. |
| `basic_auth_group_id` | host, route `access` | Same idea with `basic_auth_groups`: reused when same name + same `source_type`, `file_name` and identical users (username + `password_hash`, same order); else created (editors only). Unmatched references become null (on a route override, the route is disabled). |
| `access_list_id` | host | Looks for the list with that `id` in `access_lists`. Reused when an existing list has the same name (case-insensitive), identical `rules`, `default_action`, `deny_action` and `use_client_ip`; else created (editors only), renamed on name conflict. |
| `access_list_id` | route `access` | Kept **only if it equals the host's `access_list_id`** (it is mapped to the same list). Any other value is dropped and the route is disabled. So a route override can only use the host's list (or none). |
| `security_policy_id` | host, route `access` | Not in the bundle. Kept only if a caddy-security policy with that id exists on the target server. |
| Certificates | host | By file path (`tls_cert_file`, `tls_key_file`), never by id. |

## 10. Referenced objects

### 10.1 `forward_auth_providers[]`

| Field | Type | Notes |
|---|---|---|
| `id` | int | Bundle-local key. |
| `name` | string | **Required**. |
| `url` | string | **Required**. Auth server address; `http://` is added if no scheme. Single token. E.g. `http://authelia:9091`. |
| `auth_path` | string | Verify endpoint (`forward_auth … { uri <auth_path> }`), e.g. `/api/authz/forward-auth` (Authelia), `/outpost.goauthentik.io/auth/caddy` (Authentik), `/oauth2/auth` (oauth2-proxy). |
| `trust_headers` | string | Headers copied from the auth response to the upstream, one per line (commas/spaces split): `"Remote-User\nRemote-Groups\nRemote-Email"`. |
| `proxy_paths` | string | Paths on every protected site that are passed straight to the auth server (each must start with `/`), e.g. `/outpost.goauthentik.io/*`. |
| `health_check` | bool | Check the auth server and show a "sign-in unavailable" page when down. |
| `health_path` | string | Path to check (`""` = the preset's default or passive only). |
| `preset` | string | `authelia`, `authentik`, `oauth2-proxy`, `keycloak`, `kanidm`, `zitadel`, `tinyauth`, `pocketid`, or `""`. Selects default health path. |
| `login_redirect` | string | URL to send 401'd visitors to (oauth2-proxy style), single token. |
| `extra_config` | string | Extra lines inside the `forward_auth` block, e.g. `header_up X-Forwarded-Uri {uri}`. Balanced braces. |

### 10.2 `basic_auth_groups[]` and `basic_auth_files`

| Field | Type | Notes |
|---|---|---|
| `id` | int | Bundle-local key. |
| `name` | string | Group name. |
| `source_type` | string | `inline` (users listed here) or `file` (users in a `.basicauth` file in the data dir). |
| `file_name` | string | For `file`: base name, `.basicauth` appended if missing, no path components. |
| `users` | array | For `inline`: `[{ "username": "alice", "password_hash": "$2a$14$…" }]`. **Only bcrypt `password_hash` is imported**; a plaintext `password` is ignored on import (exports strip it). Users without a hash are dropped. Usernames may not contain spaces, quotes, braces, `#` or backticks. |

`basic_auth_files`: `{ "<file_name>": "<content>" }`, content one `username bcrypt-hash` (or `username password`) per line, `#` comments allowed. On import an existing file with different content is never overwritten; the imported one is saved as `<name>-imported<N>.basicauth`. If the file is neither on the server nor in the bundle, a warning tells you to create it.

### 10.3 `access_lists[]`

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | int | | Bundle-local key; must equal the host's `access_list_id`. |
| `name` | string | | **Required**. |
| `description` | string | `""` | |
| `default_action` | string | `allow` | `allow` or `deny` when no rule matches. |
| `deny_action` | string | `403` | `403`, `404`, or `abort` (close the connection). |
| `use_client_ip` | bool | false | Match the client IP derived from trusted proxies (`client_ip`) instead of the connecting address (`remote_ip`). |
| `rules` | array | `[]` | Checked top to bottom; **first match wins**. |

Rule: `{ "action": "allow"|"deny", "type": "...", "value": "...", "comment": "", "refresh_hours": 0 }`

| `type` | `value` |
|---|---|
| `ip` | IPs/CIDRs, one per line (commas/spaces split). Each must be valid. |
| `file` | Paths to IP list files, one per line. |
| `url` | URLs of downloadable IP lists, one per line; `refresh_hours` 0 (=24) … 720. |
| `lan` | (none) private/LAN ranges. |
| `host` | Hostnames (reverse-DNS/`remote_host`, needs caddy-remote-host). |
| `any` | (none) matches every client. |

Unknown types become `ip`; unknown actions become `allow`; `ip`/`file`/`url`/`host` rules with no value are dropped.

## 11. `custom_blocks[]`

Raw Caddyfile text inserted at a line of the host's generated block (the UI's "insert custom code here" feature).

| Field | Type | Notes |
|---|---|---|
| `host_id` | int | `0`, or the bundle host's `id` (blocks with another host id are skipped). |
| `route_id` | int or null | Bundle-local route `id`, or null for host level. Blocks pointing at a route that wasn't imported are skipped. |
| `line_index` | int | Line position in the generated block; must be a position where insertion is allowed. |
| `content` | string | Caddyfile lines, balanced braces. |
| `anchor_ref` | string | Regenerated on import. |

Line positions depend on the generated output, so hand-written bundles should leave `custom_blocks` empty and use a `custom` host/route type or `proxy_headers.custom` instead.

## 12. Layer 4 (TCP/UDP) hosts

* `type: "l4"`, `hostnames` usually empty, `tls_mode` irrelevant.
* Listen ports: `listeners` + `custom_ports` as `"tcp:<port>"`, `"udp:<port>"` or `"tcp+udp:<port>"`, with `port_80`/`port_443` false (§5.1).
* Several L4 hosts can listen on the same port; their routes are combined in host order. A TCP port also used by HTTP hosts (e.g. 443) becomes a `layer4` listener wrapper in front of the HTTP server: connections that no L4 route matches continue to the HTTP sites, so give such hosts a matcher (e.g. `tls` + SNI), never `any`.
* Matching: the host's **routes** (type `l4`, in order) come first, then the host's own default (`l4_matcher` + `dest_host`). Each is a caddy-l4 `route` with a matcher set: the matcher (`tls`/`quic` with `sni`/`alpn`, `http` with host, `regexp`, `custom` lines from `custom_config`, or a protocol name), AND the host's IP conditions (`ip_match_*`, `lan_only`, CrowdSec when in effect).
* A route or host with empty `dest_host` writes nothing.
* `l4_proxy_protocol` `v1`/`v2` sends the PROXY header upstream.

## 13. Examples

### 13.1 Minimal reverse proxy

```json
{
  "format": "cmddy-host",
  "version": 1,
  "host": {
    "id": 1,
    "name": "Nextcloud",
    "type": "reverse_proxy",
    "hostnames": "cloud.example.com",
    "enabled": true,
    "listeners": [
      { "enabled": true, "scheme": "http", "port": "80" },
      { "enabled": true, "scheme": "https", "port": "443" }
    ],
    "port_80": true,
    "port_443": true,
    "custom_ports": "",
    "force_https": true,
    "upstreams": [ { "enabled": true, "scheme": "http", "host": "192.168.1.20", "port": "11000" } ],
    "dest_scheme": "http",
    "dest_host": "192.168.1.20",
    "dest_port": "11000",
    "websocket": true,
    "proxy_headers": {
      "host": true, "host_value": "{host}", "x_real_ip": true, "x_forwarded_for": true,
      "x_forwarded_proto": true, "x_forwarded_host": true, "x_forwarded_port": true,
      "x_forwarded_prefix": true, "forwarded": true
    },
    "tls_mode": "global",
    "hsts_enabled": true
  },
  "routes": [],
  "custom_blocks": [],
  "forward_auth_providers": [],
  "basic_auth_groups": []
}
```

### 13.2 Full-featured host: load balancing, health checks, forward auth, IP access list, multiple routes with nested access overrides

* Host: three load-balanced backends (one on another port), HTTP health check, Authelia forward auth with `/api/*` bypassed, an IP access list, a custom rate limit.
* Route 1 `/admin/*`: own access control — LAN + VPN subnet only, no sign-in change (still Authelia, copied in).
* Route 2 `/metrics`: own access control — only the Prometheus server's IP, no sign-in.
* Route 3 `/static/*`: static files.
* Route 4 `/ws/*`: separate load-balanced WebSocket backends with their own TCP health check.
* Route 5 `/old/*`: custom redirect.

```json
{
  "format": "cmddy-host",
  "version": 1,
  "host": {
    "id": 10,
    "name": "Example App",
    "type": "reverse_proxy",
    "hostnames": "app.example.com\nwww.app.example.com",
    "enabled": true,
    "color": "#3b82f6",
    "notes": "Main application",
    "security_tag": "production",
    "listeners": [
      { "enabled": true, "scheme": "http", "port": "80" },
      { "enabled": true, "scheme": "https", "port": "443" },
      { "enabled": true, "scheme": "https", "port": "8443", "note": "partner access" }
    ],
    "port_80": true,
    "port_443": true,
    "custom_ports": "8443",
    "force_https": true,
    "upstreams": [
      { "enabled": true, "scheme": "http", "host": "10.0.0.11", "port": "8080" },
      { "enabled": true, "scheme": "http", "host": "10.0.0.12", "port": "8080" },
      { "enabled": true, "scheme": "http", "host": "10.0.0.13", "port": "9000", "note": "bigger box" },
      { "enabled": false, "scheme": "http", "host": "10.0.0.14", "port": "8080", "note": "spare" }
    ],
    "dest_scheme": "http",
    "dest_host": "10.0.0.11,10.0.0.12,10.0.0.13:9000",
    "dest_port": "8080",
    "load_balance": {
      "policy": "cookie",
      "policy_arg": "lb_sticky",
      "try_duration": "5s",
      "try_interval": "250ms",
      "retries": 2,
      "fail_duration": "30s",
      "max_fails": 3
    },
    "websocket": false,
    "proxy_headers": {
      "host": true, "host_value": "{host}", "x_real_ip": true, "x_forwarded_for": true,
      "x_forwarded_proto": true, "x_forwarded_host": true, "x_forwarded_port": true,
      "x_forwarded_prefix": true, "forwarded": true,
      "custom": "X-App-Env production",
      "custom_down": "X-Frame-Options SAMEORIGIN\n-Server"
    },
    "tls_mode": "global",
    "tls_protocols": "tls1.2-tls1.3",
    "hsts_enabled": true,
    "forward_auth_id": 1,
    "auth_bypass_paths": "/api/*\n/favicon.ico",
    "basic_auth_group_id": null,
    "security_policy_id": null,
    "lan_only": false,
    "ip_match_type": "",
    "ip_match_values": "",
    "ip_match_not": false,
    "geoip_mode": "whitelist",
    "geoip_countries": "US,CA",
    "fail2ban_mode": "on",
    "fail2ban_file": "",
    "crowdsec_mode": "",
    "appsec_mode": "",
    "threat": {
      "override_policy": true,
      "policy": { "max_retry": 5, "find_time": 600, "ban_time": 3600, "status_codes": "401\n403", "paths": "/wp-login.php" },
      "ignore_ips": "203.0.113.10",
      "crowdsec_ignore_ips": ""
    },
    "access_list_id": 7,
    "rate_limit": {
      "mode": "custom",
      "zones": [
        { "name": "api", "key": "client_ip", "events": 100, "window_sec": 60, "paths": "/api/*", "methods": "" },
        { "name": "login", "key": "ip", "events": 10, "window_sec": 60, "paths": "/login", "methods": "POST" }
      ]
    },
    "health": {
      "mode": "http",
      "target": "/healthz",
      "expect_status": "200",
      "expect_body": "",
      "skip_tls_verify": false,
      "interval_sec": 15,
      "timeout_sec": 5,
      "down_after_sec": 60,
      "down_page": "on"
    },
    "maintenance": { "on": false, "message": "", "bypass": "10.0.0.0/8" },
    "status_page": { "include": "show", "name": "Example App", "description": "Customer portal" },
    "stats_api": { "mode": "" },
    "request_log": { "mode": "" },
    "waf": { "mode": "block", "paranoia": 1, "anomaly_threshold": 5, "exclude_rules": "", "directives": "" }
  },
  "routes": [
    {
      "id": 101,
      "path_matcher": "/admin/*",
      "type": "reverse_proxy",
      "sort_order": 1,
      "notes": "Admin UI: LAN and VPN only",
      "upstreams": [ { "enabled": true, "scheme": "http", "host": "10.0.0.20", "port": "8081" } ],
      "proxy_headers": {
        "host": true, "host_value": "{host}", "x_real_ip": true, "x_forwarded_for": true,
        "x_forwarded_proto": true, "x_forwarded_host": true, "x_forwarded_port": true,
        "x_forwarded_prefix": true, "forwarded": true
      },
      "access_override": true,
      "threat_override": true,
      "access": {
        "forward_auth_id": 1,
        "auth_bypass_paths": "",
        "lan_only": false,
        "ip_match_type": "remote_ip",
        "ip_match_values": "192.168.0.0/16\n10.8.0.0/24",
        "ip_match_not": false,
        "geoip_mode": "none",
        "access_list_id": null,
        "rate_limit": { "mode": "off", "zones": [] }
      }
    },
    {
      "id": 102,
      "path_matcher": "/metrics",
      "type": "reverse_proxy",
      "sort_order": 2,
      "upstreams": [ { "enabled": true, "scheme": "http", "host": "10.0.0.11", "port": "9100" } ],
      "proxy_headers": { "host": true, "host_value": "{upstream_hostport}" },
      "access_override": true,
      "access": {
        "ip_match_type": "remote_ip",
        "ip_match_values": "10.0.0.50",
        "ip_match_not": false,
        "geoip_mode": "none",
        "rate_limit": { "mode": "off", "zones": [] }
      }
    },
    {
      "id": 103,
      "path_matcher": "/static/*",
      "type": "static",
      "sort_order": 3,
      "strip_prefix": "/static",
      "root_dir": "/srv/example-app/static",
      "browse_enabled": false
    },
    {
      "id": 104,
      "path_matcher": "/ws/*",
      "type": "reverse_proxy",
      "sort_order": 4,
      "websocket": true,
      "upstreams": [
        { "enabled": true, "scheme": "http", "host": "10.0.0.31", "port": "7000" },
        { "enabled": true, "scheme": "http", "host": "10.0.0.32", "port": "7000" }
      ],
      "load_balance": { "policy": "ip_hash", "fail_duration": "10s", "max_fails": 2 },
      "proxy_headers": {
        "host": true, "host_value": "{host}", "x_real_ip": true, "x_forwarded_for": true,
        "x_forwarded_proto": true, "stream_close_delay": "5m"
      },
      "health": { "mode": "tcp", "interval_sec": 10, "timeout_sec": 3 }
    },
    {
      "id": 105,
      "path_matcher": "/old/*",
      "type": "custom",
      "sort_order": 5,
      "custom_config": "redir https://app.example.com/new{uri} 301"
    }
  ],
  "custom_blocks": [],
  "forward_auth_providers": [
    {
      "id": 1,
      "name": "Authelia",
      "url": "http://authelia:9091",
      "auth_path": "/api/authz/forward-auth",
      "trust_headers": "Remote-User\nRemote-Groups\nRemote-Email\nRemote-Name",
      "proxy_paths": "",
      "health_check": true,
      "health_path": "",
      "preset": "authelia",
      "login_redirect": "",
      "extra_config": ""
    }
  ],
  "basic_auth_groups": [],
  "access_lists": [
    {
      "id": 7,
      "name": "Office and VPN",
      "description": "Block a bad range, allow office/VPN, then everyone else",
      "default_action": "allow",
      "deny_action": "403",
      "use_client_ip": false,
      "rules": [
        { "action": "deny", "type": "ip", "value": "198.51.100.0/24", "comment": "abusive range" },
        { "action": "allow", "type": "lan", "value": "", "comment": "LAN" },
        { "action": "allow", "type": "ip", "value": "203.0.113.0/24\n10.8.0.0/24", "comment": "office + VPN" },
        { "action": "deny", "type": "url", "value": "https://www.spamhaus.org/drop/drop.txt", "comment": "Spamhaus DROP", "refresh_hours": 12 }
      ]
    }
  ]
}
```

Notes on this example:
* Route 103 uses `strip_prefix` equal to its matcher's prefix. On a host without overrides that renders as `handle_path /static/*`; here the host is scoped (access rules are repeated inside each block), so it renders as `handle /static/* { …rules… uri strip_prefix /static … }`. The effect is the same.
* Routes 101 and 102 override access, so the host is rendered "scoped". Route 101 copies the Authelia reference because overrides replace everything; route 102 has no sign-in at all.
* `access_list_id` on route overrides may only be the host's list (`7`) or null.

### 13.3 Basic auth (inline) with a static host

```json
{
  "format": "cmddy-host",
  "version": 1,
  "host": {
    "id": 2,
    "name": "Downloads",
    "type": "static",
    "hostnames": "files.example.com",
    "enabled": true,
    "listeners": [ { "enabled": true, "scheme": "https", "port": "443" } ],
    "port_443": true,
    "root_dir": "/srv/downloads",
    "browse_enabled": true,
    "tls_mode": "global",
    "basic_auth_group_id": 3
  },
  "routes": [],
  "basic_auth_groups": [
    {
      "id": 3,
      "name": "Family",
      "source_type": "inline",
      "file_name": "",
      "users": [
        { "username": "alice", "password_hash": "$2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG" }
      ]
    }
  ]
}
```

(Replace the hash with a real bcrypt hash, e.g. from `caddy hash-password`.)

### 13.4 Plain-HTTP internal host on a custom port, allow-list by IP, blocking a single address

```json
{
  "format": "cmddy-host",
  "version": 1,
  "host": {
    "id": 4,
    "name": "Internal dashboard",
    "type": "reverse_proxy",
    "hostnames": "",
    "enabled": true,
    "listeners": [ { "enabled": true, "scheme": "http", "port": "8088" } ],
    "port_80": false,
    "port_443": false,
    "custom_ports": "http:8088",
    "tls_mode": "off",
    "upstreams": [ { "enabled": true, "scheme": "https", "host": "dash.lan", "port": "443" } ],
    "dest_scheme": "https",
    "dest_host": "dash.lan",
    "dest_port": "443",
    "proxy_headers": { "host": true, "host_value": "{upstream_hostport}", "x_forwarded_for": true, "tls_insecure_skip_verify": true },
    "lan_only": true,
    "ip_match_type": "remote_ip",
    "ip_match_values": "192.168.1.66",
    "ip_match_not": true
  },
  "routes": []
}
```

### 13.5 Layer 4: SNI routing on 443 plus a WireGuard UDP host

```json
[
  {
    "format": "cmddy-host",
    "version": 1,
    "host": {
      "id": 20,
      "name": "TLS passthrough",
      "type": "l4",
      "enabled": true,
      "l4_protocol": "tcp",
      "listeners": [ { "enabled": true, "scheme": "tcp", "port": "443" } ],
      "port_80": false,
      "port_443": false,
      "custom_ports": "tcp:443",
      "l4_matcher": "tls",
      "l4_sni": "git.example.com",
      "upstreams": [ { "enabled": true, "scheme": "tcp", "host": "10.0.0.40", "port": "443" } ],
      "dest_host": "10.0.0.40",
      "dest_port": "443",
      "ip_match_type": "",
      "crowdsec_mode": "",
      "appsec_mode": ""
    },
    "routes": [
      {
        "id": 201,
        "type": "l4",
        "sort_order": 1,
        "l4_protocol": "tcp",
        "l4_matcher": "tls",
        "l4_sni": "vpn.example.com",
        "l4_alpn": "",
        "dest_host": "10.0.0.41",
        "dest_port": "443",
        "l4_proxy_protocol": "v2"
      },
      {
        "id": 202,
        "type": "l4",
        "sort_order": 2,
        "l4_protocol": "tcp",
        "l4_matcher": "tls",
        "l4_sni": "mail.example.com\nimap.example.com",
        "dest_host": "10.0.0.42,10.0.0.43",
        "dest_port": "443"
      }
    ]
  },
  {
    "format": "cmddy-host",
    "version": 1,
    "host": {
      "id": 21,
      "name": "WireGuard",
      "type": "l4",
      "enabled": true,
      "l4_protocol": "udp",
      "listeners": [ { "enabled": true, "scheme": "udp", "port": "51820" } ],
      "port_80": false,
      "port_443": false,
      "custom_ports": "udp:51820",
      "l4_matcher": "any",
      "upstreams": [ { "enabled": true, "scheme": "udp", "host": "10.0.0.9", "port": "51820" } ],
      "dest_host": "udp/10.0.0.9:51820",
      "dest_port": "51820",
      "lan_only": false
    },
    "routes": []
  }
]
```

If port 443 is also used by HTTP hosts, the TLS host above becomes a listener wrapper: only the listed SNI names are passed through, everything else continues to the HTTP sites.

### 13.6 Several hosts in one file (bulk format)

```json
{
  "format": "cmddy-hosts",
  "hosts": [
    { "format": "cmddy-host", "version": 1, "host": { "id": 1, "name": "A", "type": "reverse_proxy", "hostnames": "a.example.com", "enabled": true, "listeners": [{"enabled": true, "scheme": "https", "port": "443"}], "port_443": true, "upstreams": [{"enabled": true, "scheme": "http", "host": "10.0.0.1", "port": "80"}], "dest_scheme": "http", "dest_host": "10.0.0.1", "dest_port": "80", "proxy_headers": {"host": true, "host_value": "{host}", "x_forwarded_for": true, "x_forwarded_proto": true} }, "routes": [] },
    { "format": "cmddy-host", "version": 1, "host": { "id": 2, "name": "B", "type": "reverse_proxy", "hostnames": "b.example.com", "enabled": true, "listeners": [{"enabled": true, "scheme": "https", "port": "443"}], "port_443": true, "upstreams": [{"enabled": true, "scheme": "http", "host": "10.0.0.2", "port": "80"}], "dest_scheme": "http", "dest_host": "10.0.0.2", "dest_port": "80", "proxy_headers": {"host": true, "host_value": "{host}", "x_forwarded_for": true, "x_forwarded_proto": true} }, "routes": [] }
  ]
}
```

Each bundle is independent: references (`forward_auth_id`, …) only resolve against objects in the **same** bundle, so repeat a shared provider in each bundle that uses it (it is created once and reused for the rest by name).

## 14. Checklist for generating a valid file

1. `format: "cmddy-host"`, `version: 1`; omit timestamps.
2. `host.name` non-empty; `host.type` one of the four types; `enabled: true`.
3. HTTP host: write `listeners` **and** the matching `port_80` / `port_443` / `custom_ports` (§5.1); write `upstreams` **and** the matching `dest_scheme` / `dest_host` / `dest_port` (§5.2). All enabled upstreams share one scheme.
4. Set `proxy_headers` explicitly (§6) on the host and on every `reverse_proxy` route.
5. `tls_mode: "custom"` needs both file paths.
6. Every route has `type` and a distinct increasing `sort_order`; specific paths first; no empty matcher unless it is meant to catch everything.
7. Every `forward_auth_id` / `basic_auth_group_id` / `access_list_id` has a matching object with that `id` in the same bundle; route overrides may only use the host's `access_list_id`.
8. Route `access_override` replaces **all** host access rules for that path; copy what should still apply.
9. Single-token fields have no spaces or quotes; lists are one value per line; IPs/CIDRs and country codes are valid.
10. L4 hosts: `type: "l4"`, ports as `tcp:`/`udp:`/`tcp+udp:` in `custom_ports`, `port_80`/`port_443` false, `l4_matcher` set, routes of type `l4`, UDP upstreams as `udp/host:port`.
11. Leave `custom_blocks` empty unless copying from a real export.
12. After import the host is **pending**: apply the configuration in CMDdy to make it live, and read the returned `warnings`.
