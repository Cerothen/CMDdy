# CMDdy: changes since the Antigravity hand-off

The new `cmddy.exe` replaces the old build. The previous build is kept as `cmddy.old.exe`.
A backup of `data/` (database, config.yaml, Caddyfile) and the previous source was taken first, in
`CMDdy-backup-<timestamp>/` next to this folder. The database upgrades itself on first start
(new columns only, no data removed).

## Sites & Routes
- The "Advanced / Code" button is gone from the list. Code injection now lives in each host's **Advanced (Code)** tab.
- A saved edit that has not been applied marks the host **Pending**, with an amber highlight. A banner on the page, and a **Pending · Apply** button in the top bar, apply every change at once.
- Hosts are applied to Caddy in list order (each site uses a `route {}` block). You can drag cards or use the arrows to reorder.
- Each card shows requests, bandwidth, errors, latency and last access. Above the list are the top 3 sites by requests, bandwidth, errors and latency.
- Each card has Export (that host's Caddyfile). **Export full Caddyfile** at the top downloads everything. Hosts also have Duplicate, Enable/Disable and a text filter.
- Colour, notes and a security tag can be set per host. They are written as a comment block in the generated Caddyfile.

## Host editor
- **General**: the proxy headers are now separate options: Host, X-Real-IP, X-Forwarded-For/Proto/Host/Port/Prefix, Forwarded (RFC 7239), extra request headers, response headers, WebSocket/streaming, and skip upstream TLS verify.
- **TLS & HTTPS**: certificate source (automatic, internal, custom files, off), allowed TLS versions, Force HTTPS, and HSTS for this host only (no includeSubDomains).
  - Force HTTPS redirects port 80 to 443. On a custom port, Caddy's `http_redirect` listener sends plain HTTP to HTTPS on the same port.
- **L4 Matching** (Layer 4 hosts, which need caddy-l4): any, TLS and QUIC (by SNI and ALPN), HTTP (by Host), SSH, RDP, PostgreSQL, OpenVPN, WireGuard, DNS, SOCKS4, SOCKS5, XMPP, Winbox, PROXY protocol, regex byte matching, or a custom matcher.
  - Transport can be TCP, UDP or both, and the PROXY protocol header can be sent upstream (v1/v2).
  - Several L4 hosts can share a port, and L4 routes are supported.
- **Access Control** (replaces the Forward Auth tab):
  - For every host type: LAN-only, plus `remote_ip` or `remote_ip_list`, each either as an allow list or as NOT (block list).
  - For HTTP(S) hosts only: forward auth, or a basic auth group when forward auth is off, plus GeoIP.

## Access Control page
- Forward auth providers.
- Basic auth groups, rendered as reusable snippets. Users can be stored inline (bcrypt-hashed) or read from a `.basicauth` file in the data directory. The file can be edited in the browser, and plain passwords in it are hashed when you save.

## Global Settings page
- Force HTTPS for all hosts.
- What unknown hostnames get: Caddy default, 404, a redirect, no response (444), or custom HTML.
- GeoIP database path.

## Dashboard
- Auto-refresh every 2, 5, 10 or 30 seconds, or Off. Refresh pauses while the tab is hidden.
- Caddy performance tiles with sparklines: CPU %, requests/sec, average latency, heap, process memory, goroutines and GC.
- pprof downloads: CPU, heap, goroutines and allocs.
- Top sites, and per-server telemetry.
- A log filter hides access logs and admin API logs.

## Users
- Admins can manage everything.
- Non-admins get **view** or **edit** per security tag. `*` means all tags; `untagged` means hosts without a tag. This is enforced by the server, not just hidden in the UI.

## Safety
- Every apply validates the Caddyfile with Caddy first. If Caddy rejects it, the previous Caddyfile is restored and Caddy's error is shown.
- Saving a host no longer resets fields that weren't on the form.

## Update 2: auto-start, crash restart, toolchain, responsive UI
- **Auto-start**: Caddy starts automatically when CMDdy launches (Global Settings → Caddy process). It runs the last applied Caddyfile, so pending edits stay pending.
- **Crash restart**: if Caddy exits unexpectedly it is restarted after a delay. Each further attempt waits longer (up to 6× the delay). The attempt limit and the delay are configurable, and 0 attempts means unlimited. The counter resets after 2 minutes of stable running, or when you start Caddy by hand. The dashboard and sidebar show restart status, the last crash, and "gave up".
- **Build tools**: Go and xcaddy come from config.yaml if set. Otherwise the data directory, PATH and the usual install folders are searched. If no xcaddy is found, Go runs it directly (`go run github.com/caddyserver/xcaddy/cmd/xcaddy@latest`). Plugin Center shows which tools were found.
- **Proxy headers**: new hosts and routes start with every forwarding header on. Host is passed through as `{host}`. Existing hosts keep their settings.
- **Sidebar**:
  - Grouped sections.
  - A live Caddy status panel with Start and Apply buttons.
  - A pending-changes badge on Sites & Routes, and an L4 badge when caddy-l4 is installed.
  - A user card with sign-out.
  - A collapsible icon-only mode on desktop (remembered).
  - An off-canvas menu with a backdrop on tablets and phones.
- **Responsive**: every page was checked at 1440, 820 and 390 px wide with no horizontal scrolling. On phones, editors open full-screen with scrollable tabs and a sticky save bar.

## Update 3: builds that work out of the data folder, binary management
- **Build fix**: a standalone `go.exe` (like the one in `data/`) has no Go installation (GOROOT), so it could not build anything. Builds now check for this. If the Go found is unusable, the latest Go toolchain is downloaded once from proxy.golang.org into `data/build/go` and used instead.
- **Self-contained build environment**: GOPATH, the module cache, the build cache and temp files all go to `data/build`. Builds set `GOROOT`, `GOPATH`, `GOMODCACHE`, `GOCACHE`, `GOTMPDIR`/`TMP`/`TEMP`, `GOENV=off`, `GOFLAGS=-modcacherw`, `GOTOOLCHAIN=auto` and `CGO_ENABLED=0`, and point xcaddy at the same Go.
- **Cleanup**: "Clean up build files afterwards" in Plugin Center is on by default. It removes the caches and temp files in `data/build` and keeps the Go toolchain for the next build. A "Clean up build files" button does the same on demand.
- **Built binaries** go to `data/bin`, named `caddy_<plugins>_<YYYYMMDD-HHmmss>.exe` (for example `caddy_l4-cloud_20261129-140440.exe`). Plugin Center lists them with Use and Delete buttons.
- **Binary selection**: in Global Settings → Caddy process, choose the config.yaml binary or any build. Switching checks the current Caddyfile against the new binary and then restarts Caddy. If the new binary fails, the previous one is restored. The choice is remembered across restarts.
- **After a build**, a prompt asks whether to switch to the new binary now.
- **Dashboard "Caddy binary" card** (above the logs): executable path, size and modified date, Caddy version, non-standard plugins (with module counts), the exact command line, working directory and start time. These are read once each time the process starts.

## Update 4: Build Center, Linux, fail2ban/CrowdSec, Certificate Center
- **Build Center** (was Plugin Center):
  - Builds always target the OS and CPU that CMDdy itself runs on (shown as "Builds for").
  - A missing Go is downloaded for this OS into `data/build/go`, and a missing xcaddy is installed into `data/build/tools`. Both are kept by the cleanup.
  - Quick-add buttons for fail2ban (`github.com/Javex/caddy-fail2ban`) and CrowdSec (`github.com/hslatman/caddy-crowdsec-bouncer/http` and `/layer4`), with badges showing what the current binary has.
  - Building with no plugins gives a standard Caddy (`caddy_std_<date-time>`).
- **No Caddy yet**: if the configured Caddy binary doesn't exist and no build is selected, every page except the Build Center is hidden and auto-start is skipped. After the first build, the new binary is selected, Caddy starts and the full menu appears. If config.yaml's binary is missing but builds exist, the newest build is used.
- **Linux**: CMDdy builds for Linux (amd64 and arm64; also Windows arm64 and macOS). See `README-linux.md` for running it, including a systemd unit (`cmddy.service`) that lets Caddy bind ports 80/443 without root. `build.sh` builds every platform.
- **fail2ban**:
  - Per host (Access Control tab → Threat blocking): drop requests from IPs listed in a fail2ban ban file (`fail2ban` matcher + `abort`).
  - The default ban file is set in Global Settings (`data/fail2ban/banned-ips` if blank). Hosts can override it.
- **CrowdSec**:
  - Global Settings → Threat blocking holds the Local API URL, bouncer API key and pull interval. The key is never sent back to the browser.
  - Per host: HTTP hosts get the `crowdsec` handler, and L4 hosts get the `crowdsec` connection matcher.
  - Hosts with CrowdSec on but no API key get a warning comment instead of a broken config.
- **One entry per line**: hostnames, security tags, bypass paths and IP addresses/CIDRs are now multi-line boxes with one entry per line. Old comma-separated values are converted when you open a host.
- **Several security tags per host**: users see or edit a host when any of its tags is granted to them.
- **GeoIP picker**: a dropdown to search countries by full name or code (e.g. "canada" or "CA"), with checkboxes, flags and removable chips. Enter toggles the top match.
- **Certificate Center** (new page):
  - Lists every certificate in Caddy's storage with its names, issuer, key type, expiry (with renewal status) and the hosts that use it. Non-admins see only certificates for their hosts.
  - Export the certificate chain (.crt). Admins can also export the private key (.key) or chain plus key (.pem); key exports are audit-logged.
  - Re-issue moves a certificate into `data/cert-backups/<date-time>/` (nothing is deleted) and restarts Caddy so it obtains a new one.
  - Exports the root certificate of Caddy's local CA for installing on devices.
  - An optional storage folder override (the default is the folder Caddy reports itself).
- **Wildcard certificates**:
  - Add `example.com` to get a `*.example.com` certificate through DNS-01. This needs a DNS provider on the TLS page and its caddy-dns plugin.
  - Every host that is a direct subdomain then uses it instead of its own certificate (Caddy 2.10+). The host editor's TLS tab says when a host is covered.
  - Subdomains without a host get a 404 (or a dropped connection if unknown hosts are set to 444).

## Update 5: threat blocking you can manage, GeoIP fix, portable hosts
- **GeoIP error fixed**: Caddy refused the whole config because the country database file was missing.
  - Global Settings → GeoIP database shows whether the file exists and has a **Download free DB-IP Lite database** button (no account needed), or downloads MaxMind GeoLite2 with your account ID and license key. Files go to `data/geoip/` and the path is set for you.
  - Applying with a country filter but no database now stops with a clear message instead of a Caddy error, and the host editor warns about it.
  - **LAN and private addresses always pass the country filter.** To block them, use the host's client IP restrictions.
- **Caddy's files stay in the data folder**: Caddy now runs with its working folder, config and certificate storage in `data/caddy/`. Certificates Caddy already had in its default user folder are copied over once on first start (the originals are left alone), so no certificates are re-issued.
- **fail2ban, managed by CMDdy**: a built-in ban engine reads Caddy's access logs and writes the ban files Caddy's fail2ban plugin watches, so a separate fail2ban server is no longer needed.
  - Global Settings: allowed failures, counting window, ban length (or permanent), which status codes (401, 403, 4xx…) and paths (/wp-login.php, /.env…) count as failures, whether a ban covers all hosts or only the one, longer bans for repeat offenders, a whitelist, and "never ban LAN addresses".
  - Each host can use its own rules and add its own whitelist. Whitelisted addresses are excluded in the Caddyfile too.
  - An external fail2ban ban file can still be added globally or per host.
- **CrowdSec management**: test the connection, list active decisions with time left, look up an IP, remove a decision or all decisions for an IP, and ban an IP or range for a set time. Listing and changing decisions needs a CrowdSec machine login (`cscli machines add cmddy --password …`); the bouncer key only reads. Global and per-host CrowdSec whitelists.
- **Threat Blocking page** (new): active bans with how long each lasts and the time left, unban, manual bans for all hosts or one host, ban history, IPs close to a ban, and the CrowdSec tools. Each host's Access Control tab lists and manages its own bans. Global Settings shows the active bans too.
- **Dashboard**: a threat-blocking summary with active bans, bans in the last 24 hours, requests dropped from banned IPs, CrowdSec status, recent bans, blocked requests by host and the most banned IPs.
- **Plugin-dependent features are greyed out** when the running Caddy lacks the plugin, and hovering shows which one to add in the Build Center: Layer 4 hosts (caddy-l4), GeoIP (caddy-maxmind-geolocation), fail2ban (caddy-fail2ban), CrowdSec (caddy-crowdsec-bouncer http/layer4), and DNS-01 providers and wildcard certificates (caddy-dns/<provider>).
- **Export / import single hosts**: each host card has **Export host**, which downloads a `.host.json` with the host, its routes, custom code, threat rules and the forward-auth provider or basic-auth group it uses. **Import hosts** on Sites & Routes takes one or more of those files. Providers and groups with the same name and settings are reused, and anything that differs is added under a new name (existing password files are never overwritten). A host whose hostname is already in use is imported disabled.

## Update 6: per-host statistics history and backend health checks
- **Stats button on every host** (Sites & Routes) opens a summary with requests, error rate (4xx/5xx), bandwidth sent/received, response time, backend uptime and outages, with charts for:
  - the last hour (per minute), the last 24 hours (per hour), the last 3 months (per day) and the last 2 years (per week).
  - Hover a chart for the exact values. Recent Caddy errors for the host (such as `dial tcp …: i/o timeout`, collapsed when repeated) and the top error paths are listed below the charts.
- **Long-term history** is stored in the database (`host_stats` table) and collected from Caddy's access logs while CMDdy runs.
- **Condensing**: Global Settings → Statistics history sets how long minute, hour and day detail is kept. Older rows are merged into hours, then days, then weeks, and weeks past a limit can be deleted. It runs every hour (can be turned off) and there is a **Condense now** button. Totals never change when condensing.
- **Backend health checks**: TCP connect (default), ping, or an HTTP(S) request with an expected status (e.g. `200-399`) and optional text in the response (e.g. `ok`). Interval, timeout and failures-before-down are global defaults (Global Settings → Backend health checks) with a per-host override in the host editor's new **Health** tab. Static and custom hosts are not checked unless you turn it on.
  - Results go into the history (uptime %, check response time, failed checks) and up/down changes are recorded as outages.
  - Host cards show the backend state.
- **"Backend down" page**: when a backend has been down longer than the configured time (global or per host), visitors get a clean 503 page instead of Caddy's error. It switches on and off without reloading Caddy, and goes away as soon as a check passes. The heading, message, auto-refresh or a full custom HTML page can be set; there is a preview link.

## Update 7: down page fixes
- The "backend down" page now comes before forward auth and basic auth, so it shows even when the sign-in server is the part that is unreachable. It is served for every path. IP, country and ban rules still apply first.
- Host cards and the Stats view say "down page needs Apply" when the page is switched on but the running configuration doesn't include it yet.
- While a backend is down, its failed requests are counted as "during outage" (grey in the Requests chart) instead of as errors, and they are left out of the error lists.
- **Clear errors** in a host's Stats view empties its recent error list and top error paths.
- A path-only health check target (e.g. `/health`) is ignored for TCP and ping checks instead of failing.

## Update 8: easier to configure, safer to change
Nothing that could be set before has been removed; the new helpers only fill in or explain fields.
- **Sign-in servers are health-checked.** Each forward auth provider can be checked (TCP to its URL, on by default). While it is down, protected hosts show a "sign-in unavailable" page (503) instead of Caddy's 502. It switches without a reload, like the backend down page; turning it on needs one Apply.
- **Forward auth presets** for Authentik, Authelia, VoidAuth, Tinyauth, oauth2-proxy, and Keycloak, Kanidm, Zitadel and Pocket ID (through oauth2-proxy or Tinyauth, since they are OIDC providers). Providers also gained **pass-through paths** (e.g. `/outpost.goauthentik.io/*`), a **redirect when not signed in** (for oauth2-proxy) and **extra lines** for the `forward_auth` block.
- **Host presets** (General tab): Jellyfin, Emby, Plex, Home Assistant, Nextcloud, Immich, Vaultwarden, Grafana, Uptime Kuma, Proxmox VE, UniFi, Portainer, any WebSocket app, static site. Each fills in the port, scheme, WebSocket, TLS-verify and health check, with a short tip.
- **Test upstream** button next to the upstream fields: connects to what you typed, saved or not.
- **Why was this blocked?** Enter a client IP, path and (optionally) country; it walks the host's rules in Caddyfile order (bans, CrowdSec, LAN/IP rules, GeoIP, down pages, sign-in, routes) and says which one decides. In each host's Access Control tab and on the Threat Blocking page.
- **Where each setting comes from**: in a host's Health tab and fail2ban file, each field says "Global: …" or "This host", with a one-click "use global".
- **Review before Apply**: Apply shows the hosts with unapplied edits, a line-by-line diff of the Caddyfile and whether Caddy accepts it. You can turn the review off (Global Settings → Caddy). After saving a host or provider, the config is checked quietly and you are warned if Caddy would reject it.
- **Notifications** (Global Settings → Notifications): webhook (JSON), ntfy, Discord and email (SMTP). Events: backend down/up, sign-in server down/up, certificates close to expiry and not renewed, new bans (digest), Caddy crashes, failed applies. Repeat window, per-channel event filters and a "Send test" button. Passwords and tokens are never sent back to the browser.
- **Global Settings in tabs**: Caddy, Requests, Threats, Health, Stats, GeoIP, Notifications, History & backup. Links like `#/settings/health` open a tab directly.
- **Durations as text**: fields such as check interval, ban length or history retention take `90s`, `2m`, `1h30m`, `4h`, `30d`, and show what they mean as you type.
- **Dashboard → Backend health**: every checked backend and sign-in server, its state, response time, outages and down time in the last 24 hours.
- **Configuration history**: every successful Apply saves the Caddyfile and all host, route, auth and global settings (last 30 kept, in `data/history`). View the diff against what is running, or **Restore** (admins). The current state is saved first, and the restored settings are pending until you review and apply. Users, bans and statistics are not touched.
- **Full backup** download (admins): database, config.yaml, Caddyfile, basic auth and ban files and Caddy's certificates in one zip, optionally with history and the GeoIP database.
- **Logs page**: the last 5,000 Caddy and supervisor lines, live, filtered by host, level, type and text (or `/regex/`), and downloadable.
- **Bulk actions** on Sites & Routes: tick hosts to enable, disable, add or remove a tag, change health check settings, export them to one file, or delete them.

## Update 9: access lists, caddy-security, rate limits, request history, groups
Everything still works with stock Caddy and no plugins. Options that need a plugin are shown with the plugin's name and only take effect (in the Caddyfile) when the running Caddy has it; the generator leaves them out otherwise.
- **Automatic restart when a reload can't apply settings.** Some changes (for example caddy-security local accounts) can't be applied by a reload. Apply now checks the config and restarts Caddy instead; the restart is in the Audit log.
- **Access Control page in tabs**: Forward auth, Basic auth, IP access lists, caddy-security, Rate limits. Links like `#/access/ip` open a tab.
- **IP access lists** (like forward auth providers and basic auth groups): a named list of ordered ALLOW / DENY rules, first match wins. A rule can be a static IP or CIDR, the LAN (private ranges), a list file in the data directory (one IP/CIDR per line; changes are picked up within a minute and applied when nothing else is pending), or a hostname (needs `caddy-remote-host`; DNS is resolved by Caddy). Link a list to HTTP(S) hosts in their Access Control tab; **Convert to access list** turns a host's existing IP rules into one. The host's own LAN-only and IP options still work, including for L4 hosts.
- **caddy-security** (`greenpau/caddy-security`): a sign-in portal with local accounts (bcrypt, managed on the page) and/or OAuth/OIDC providers (generic OIDC, Google, GitHub, GitLab, Microsoft Entra ID, Okta, Discord, AWS Cognito, Nextcloud and more), portals on their own hostname, user transforms and policies (allowed roles, bypass paths). A host can use a policy as its sign-in method instead of forward auth or basic auth. Without the plugin, a host set to use it fails closed (503) rather than open. Secrets are never sent back to the browser.
- **Rate limits** (`mholt/caddy-ratelimit`): global zones (by client IP, hostname of the client, header, path, or one shared bucket) with events per window, jitter and sweep interval, plus per-host settings: use the global zones, add host zones, or turn limits off. Requests over the limit get 429.
- **Request history**: each request is stored with time, host, client IP, country, method, path, status, size, response time, upstream used, the signed-in user, and the outcome: permitted, blocked (and by what: IP list rule, LAN/IP rule, GeoIP, fail2ban, CrowdSec, rate limit, sign-in), backend down, client error, server error. It lives in its own SQLite file, set with `requests_db_path` in config.yaml (default `data/requests.db`). Caddy writes its normal access log and CMDdy reads it in the background and saves in batches, so Caddy is not slowed down. Global Settings → Request history sets how long to keep it, a row limit, and which outcomes to keep; each host can override this (all, only some outcomes, or off).
- **Request History page**: search by time range, host, outcome, block reason, status, method, IP or CIDR, country, path, user, upstream and response time; charts over time, top hosts/IPs/paths/countries, detail view, CSV/JSONL export, and clearing.
- **Build Center**: a list of every plugin CMDdy supports, showing which are in the current binary; tick the ones to include in a build.
- **User groups and finer permissions** (Users page, admins):
  - Groups give their members levels for each area of the app (none, view, view and edit): Dashboard, Sites & Routes, Access Control, Threat Blocking, TLS, Certificates, Global Settings, Build Center, Logs, Request History, Audit Log, and start/stop/apply Caddy. A user's own setting wins over their groups; between groups the highest level wins; unset areas follow the role. Areas with no access are hidden from the menu.
  - **Unblock only**: remove fail2ban and CrowdSec bans on any host, without other Threat Blocking edits.
  - **Inline basic auth**: change the users and passwords of inline basic auth groups (not file-based groups, and nothing else in Access Control).
  - Host permissions by tag can now be limited to parts of the host: General, Routes, TLS & HTTPS, L4, Access Control, Health, Notes & Tags. The other tabs open read-only, and the server ignores changes to them. Deleting or duplicating a host needs full edit.
  - Change from before: viewers no longer add bans just because they can edit some host; they need Threat Blocking edit (or an editor role).

## Update 10: Caddyfile guard, SSH tunnel, presets, safer editing
- **The Caddyfile is checked before every start, restart and apply.** CMDdy keeps a copy of the Caddyfile it last applied (`data/.Caddyfile.applied`). If the file on disk was changed by another program, the changed file is kept as `Caddyfile.changed-<time>`, the expected file is put back, and an Audit log entry and a notification ("The Caddyfile was changed outside CMDdy", on by default) are sent. The file is also checked every minute.
- **Error lists show server errors (5xx) only.** Not-found and other 4xx responses, and redirects, are no longer listed as errors on host cards, stats and the error lists. Requests browsers make on their own (favicon.ico, manifest.json, apple-touch-icon, robots.txt and similar) are marked "browser filler request" in the request history.
- **Access Control tables show how many hosts use each item** (forward auth, basic auth groups, IP access lists, caddy-security policies, global rate limit zones). Hover over the count to see the host names.
- The **L4 badge** on the Build Center menu item is gone.
- **Routes can be disabled** without deleting them (Disable / Enable on each route). A disabled route is left out of the Caddyfile, the request tester and usage counts.
- **Dialogs have a fixed footer**: Save and Cancel are always visible on the right, and presets sit on the left. Save is greyed out until something changes.
- **MeshCentral presets**:
  - **MeshCentral (web and agents)**: WebSockets on, the Host header passed unchanged, and open connections kept for an hour through an Apply so agents don't all reconnect at once. The paths that agents, MeshCentral Router, MeshCtrl and the Assistant use bypass forward auth. The tip lists the config.json settings: `port`, `aliasPort`, `tlsOffload`, `trustedProxy`, `agentPing` and `agentPong`, and `certUrl` so agents trust Caddy's certificate and follow its renewals.
  - **MeshCentral web relay (relayDNS)**: for the relay hostname set with `relayDNS`.
  - **MeshCentral agent port (L4, TLS passthrough)**: the most reliable agent link, set with `agentPort` and `agentAliasPort`.
  - **MeshCentral Intel AMT CIRA (MPS, L4)**.
- **Keep open connections through an Apply** (host and route proxy settings): a time such as `30m` keeps WebSockets and other long connections open after a reload (Caddy's `stream_close_delay`) instead of closing them all at once.
- **More presets**, grouped by type: LDAP, RDP, AdGuard Home, UniFi OS, Proxmox VE, Proxmox Backup Server, RustDesk, BetterDesk, Headscale, FreePBX, Dispatcharr, Matrix (Synapse, Tuwunel), SABnzbd, qBittorrent, Transmission, Deluge, Seerr, Prowlarr, Sonarr, Radarr, Lidarr, Calibre-Web, Spotweb, Tdarr, Gitea, Forgejo, Paperless-ngx, RomM, Dawarich, Linkwarden, Vaultwarden, AMP, Pelican, plus the existing ones. Presets now also add the routes the app needs (for example Matrix `.well-known`, Nextcloud CalDAV/CardDAV) and the paths that must skip forward auth or basic auth so apps, APIs and sync clients keep working (for example `/api`, `/identity`, `/notifications/hub` for Vaultwarden). The existing presets were updated the same way.
- **Advanced (Code) tab**:
  - Unsaved changes in the host editor must be saved before code can be added.
  - Tick **Show where each line comes from**, then click a line to see its source, such as "Hosts › Wiki › Access Control tab › Authentication › from Access Control › Forward auth › Authelia".
  - Code can only be added inside the host's own block. It must keep braces and quotes balanced and can't use heredocs, so it can't close the host block and add another site. Existing custom code that breaks these rules is written into the Caddyfile as a comment (and marked in the tab) instead of being used.
- **SSH tunnel** (Global Settings → SSH tunnel), for a proxy without a public IP address:
  - CMDdy logs in to a remote server with SSH and asks it to listen on the ports you choose (by default 80 and 443). Connections it receives come down the tunnel to Caddy here. The remote server only needs SSH with port forwarding allowed. Caddy's admin API port can't be forwarded.
  - Linux and other systems use OpenSSH (`ssh`). Windows uses `plink.exe` (PuTTY) from the data directory, or `plink_bin` in config.yaml, and falls back to OpenSSH. `ssh_bin` can also be set.
  - Sign in with a key (a path, or paste the key and it is stored in `data/tunnel` readable only by CMDdy) or a password (allowed but discouraged). The server's host key is remembered on the first connection, and a changed key stops the tunnel until you choose **Forget host key**.
  - The tunnel is kept alive like autossh: SSH keep-alives, a reconnect with back-off when it drops, and an end-to-end check that connects to the remote port and expects Caddy to answer through the tunnel. After a number of failed checks in a row the tunnel is restarted.
  - Monitoring: state, how long it has been connected, how long connecting took, reconnect count, round trip through the tunnel (average and 95th percentile), failed-check percentage with a chart, recent drops with reasons, and the SSH client's log.
  - If the server refuses the port forward, the page (and a notification) says to enable `AllowTcpForwarding` and `GatewayPorts` in the server's sshd_config, and explains the other common causes (ports below 1024 need root, port already in use). New notification event: "The SSH tunnel drops, reconnects or is refused".
  - **Visitors' real IP addresses reach Caddy.** The new built-in SSH client (the default; it also works on Windows without plink) reads the visitor's address that the SSH server sends with every forwarded connection and passes it to Caddy in a PROXY protocol header. It all travels inside the same SSH connection: no VPN, no second route, and nothing to install on the remote host. Caddy accepts that header only from this machine (127.0.0.1 / ::1) and only on the HTTP and HTTPS ports the tunnel feeds, so nobody else can claim a different address. IP rules, GeoIP, fail2ban, CrowdSec, rate limits, request history and X-Forwarded-For all see the real visitor. Apply the configuration after turning it on. Layer 4 ports are forwarded without the header.
  - The built-in client also shows open connections, traffic through the tunnel, the SSH keep-alive round trip and the last visitor address. It uses OpenSSH or PEM keys, not PuTTY .ppk keys.
  - Choose **System SSH** to use OpenSSH or plink.exe instead. Visitors then reach Caddy from 127.0.0.1, so IP-based rules, GeoIP, fail2ban and CrowdSec can't see their real addresses.
  - While the tunnel is on, "LAN only" rules and LAN access-list rules don't count 127.0.0.1 as the LAN. Only TCP is forwarded (no HTTP/3 or UDP hosts).
- **Security fixes** (from a review of CMDdy's own code):
  - Every value that ends up in the Caddyfile is checked when it is saved (hostnames, upstreams, paths, headers, auth settings, rate limit zones, TLS and DNS settings, global settings, imported hosts). A value can no longer close a block or add directives, and the generator quotes values with line breaks.
  - IP list files only contribute IP addresses and CIDR ranges. Before, any text in the file went into the Caddyfile, and a list could point at any file and show its contents in the code preview.
  - The custom "unknown host" HTML can't end its block early.
  - Basic auth passwords in the Caddyfile must be real bcrypt hashes.
  - DNS provider tokens are no longer sent back to the browser.
  - Sign-in is refused for 15 minutes after 8 failed attempts for one user name (or 30 from one address).
  - Changes sent from another site, including a sibling subdomain, are refused.
  - The UI can't be shown inside another site's frame, and request sizes are limited.
  - The session cookie is marked Secure behind an HTTPS proxy.
  - The ping health check can't be given command options.

## Update 10.1: fixes

- Saving a host no longer fails with `colour "#3b82f6" is not allowed`. The colour is now checked as a hex colour
  (`#3b82f6`, `#fff`) instead of as a Caddyfile word, where a leading `#` looked like a comment.
- No certificate requests until ACME is set up. Without an ACME email or DNS-01 provider (or with the new
  certificate authority "None: local certificates only"), Caddy gets `local_certs` and never contacts Let's Encrypt
  or ZeroSSL; hosts set to Automatic use Caddy's local CA. The TLS, ACME & DNS-01 page says which mode is active.
  Click Apply & Reload once after upgrading.

## Update 11: statistics API, fuller dashboard, clearer notices

- **Statistics API.** Global Settings has a new **Statistics API** tab: a read-only JSON address that Home Assistant,
  Grafana, Homepage or a script can poll. It has its own token (shown with a copy button, can be replaced), an
  optional IP allow list, and a tick box for each group of statistics: Caddy status, traffic, performance, backend
  health, threat blocking, request history (24 h), certificates and the SSH tunnel, plus the per-host groups.
  The tab lists ready-made URLs with the token in them (everything, global only, one host, only performance, total
  bandwidth, every host's traffic) and a curl example that sends the token as a header instead. Query options:
  `scope=all|global|hosts`, `host=<hostname, name or id>` (comma-separated), `types=traffic,performance,...`.
  The path is `/api/v1/stats`, changeable with `stats_api_path` in config.yaml.
- Each host has a **Statistics API** choice under Notes & Tags: follow the global groups, share only some, or leave
  the host out entirely (it then answers like an unknown host).
- **Dashboard:** new tiles for hosts (enabled / total, changes not applied), request history in the last 24 hours
  (permitted, blocked, 4xx, 5xx), response time (average, p95) and certificates (expiring, expired, next expiry),
  and an **SSH tunnel** card (state, uptime, reconnects, round trip, open connections, traffic, whether visitor
  addresses reach Caddy). Per-host numbers stay in each host's statistics popup.
- **New hosts:** Routes and Advanced (Code) show a lock and a line explaining they open once the host is created;
  clicking them says so instead of doing nothing.
- **Missing plugins** are reported the same way everywhere: a short "Needs <plugin>" badge whose tooltip names the
  full plugin, and one tidy notice per page (with a Build Center link) instead of the long sentence with the
  module path.

## Update 12: status page, maintenance mode, two-factor sign-in, imports, setup guide

- **Prometheus output.** The statistics API also answers in Prometheus text format at `/api/v1/stats/metrics`
  (or `?format=prometheus`), with the same token, scopes and groups. Every number becomes a gauge named
  `cmddy_<group>_<field>`, per-host values carry `host`, `hostname` and `id` labels. The Statistics API tab
  shows a ready-made scrape job.
- **Server-error spike alerts.** A new notification fires when a host returns at least 20 server errors (5xx) in
  5 minutes that are at least 10 % of its requests (both adjustable on the Notifications tab). It only fires again
  after the host has calmed down. Tunnel and certificate-expiry alerts were already there.
- **Public status page** (Global Settings → Status page). Shows each service as operational, degraded, outage or
  under maintenance, with uptime for 24 hours and 7 days and optionally response times. You pick the hosts and can
  give them public names; no hostnames, addresses or errors are shown. CMDdy rewrites it every 30 seconds
  as a plain file, and with a hostname set Caddy serves it there (nothing of CMDdy is exposed). A preview
  is at `/status` and `/status.json` on CMDdy's own port.
- **Maintenance mode** per host (Health tab, plus a quick switch on each host card). Visitors get a "down for
  maintenance" page (503 with Retry-After) with your message and the expected end time; listed bypass addresses still
  reach the site. It can start now or at a set time and switch itself off at an end time. Backend alerts for the
  host are muted meanwhile, and a notification can be sent when it starts and ends. After the page is added to the
  host once (one Apply), switching it on and off needs no reload.
- **Import from a Caddyfile or Nginx Proxy Manager** (Sites & Routes → Import from Caddyfile / NPM). Paste or upload
  a Caddyfile, NPM's `data/database.sqlite`, or JSON from NPM's API. Proxy hosts, path locations, redirections and
  streams (as layer 4 hosts) are converted; anything without a form becomes a Custom block host with its directives
  unchanged. You see every host first, hostnames already in use are flagged, and imported hosts start disabled.
- **Two-factor sign-in** with an authenticator app (the lock button next to your name). Scan the QR code, confirm a
  code, and save the 8 single-use recovery codes. Admins see who uses it on the Users page and can reset it for
  someone who lost their phone.
- **Setup guide** (opens once on a fresh install, and from the Dashboard's Setup guide button): choose local only,
  directly from the internet, or through the SSH tunnel; set the ACME email and authority (or keep public
  certificates off); check a hostname's DNS; then add a first host or import existing ones.

## Update 13: SSH tunnel checks through the tunnel only, on/off switch, waits for Caddy

- **Checks never leave the tunnel.** The old check dialed the public server's address from outside, which failed
  whenever sshd listens only on 127.0.0.1 (no `GatewayPorts`) and caused needless reconnects. Each connection now
  also opens a forward on a loopback port of the server (127.0.0.1, not reachable from the internet) that
  leads to a small echo service here. A check sends random bytes down the tunnel and back, which measures the full
  round trip. A second check asks Caddy, also through the tunnel, whether it answers on the forwarded HTTPS (or HTTP)
  port. The "probe address" field is gone. If the server refuses that extra forward, the tunnel falls back to the
  SSH keep-alives and says so. Works with the built-in client and with OpenSSH/plink.
- **On/off switch.** The SSH tunnel tab has a proper switch at the top. It takes effect at once (no need to save).
- **Waits for Caddy.** The tunnel connects only once Caddy is running and listening on every forwarded local port
  (status "Waiting for Caddy", with the reason). If Caddy stops listening while connected, the tunnel disconnects
  and waits, then reconnects when Caddy is back.
- Note: a forward bound to `0.0.0.0` listens publicly only when the server's sshd_config has
  `GatewayPorts clientspecified` (or `yes`). Without it, sshd binds 127.0.0.1 only.

## Update 14: server check when the tunnel connects, fixed check port, first-run setup

- **Server check on every connect.** Once the tunnel is up, CMDdy runs a short check on the SSH server:
  it lists the ports the server listens on with `ss`, or `netstat`, `/proc/net/tcp` or `lsof` when `ss` is missing
  (each is looked up before it is used), and reads the GatewayPorts/AllowTcpForwarding lines of sshd_config. Each
  forwarded port must listen where it was asked to. A port meant for visitors (bind 0.0.0.0) that only listens on the
  server's 127.0.0.1 shows a warning with fixes (GatewayPorts, restart sshd, firewall). Only the tunnel check port is
  loopback-only on purpose. The built-in client runs the check on the tunnel's own SSH connection; the system client
  uses a second SSH login with the same settings. If the account can't run commands, a note says so.
- **Health checks wait for it.** The round-trip checks start only after the server check passes. While it fails it is
  repeated every minute, and the tunnel reconnects every 5 minutes so a fixed server is picked up.
- **Fixed tunnel check port.** The echo forward uses server loopback port **37583** (changeable in the tunnel
  settings) instead of a random port. All health checks still go only through the tunnel.
- **First start without a config.** With no `--config` and no config.yaml in any of the usual places, CMDdy
  creates `data/config.yaml` with the user `admin` and a random password, saves only the hash, and prints the
  password once in the terminal (or the service log).
- The downloads no longer include a `data` folder: it is created on the first start.

## Update 14.1: documentation and attributions

- New `README.md`: every feature, installation on Windows, Linux and macOS, first start, upgrading, configuration,
  ports, security recommendations, troubleshooting, third-party software, disclaimers and trademarks.
- New `THIRD_PARTY_LICENSES.md` with the full license texts and notices of everything compiled into the
  executables (regenerate with `packaging/gen-third-party.sh`).
- Global Settings → GeoIP now shows the attribution that the DB-IP Lite (CC BY 4.0) and MaxMind GeoLite2 licenses ask for.
- CMDdy is now licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`).

## Update 15: tunnel traffic history, cipher choice, faster drop detection, latency alerts

- **Tunnel history** (Global Settings → SSH tunnel → Tunnel history): bandwidth, connections, round trip and connected
  time for the last hour, 24 hours, 3 months and 2 years, for all ports or one forwarded port, with the same charts and
  condensing as the hosts' statistics.
- **Per-port traffic**: each forwarded port shows open and total connections, bytes received and sent, and the rate
  right now. Long connections (WebSockets, streams) are counted while they are open. The status also shows the total
  throughput now; the dashboard card and the statistics API (`rate_in_bps`, `rate_out_bps`) include it.
- **Fold-outs stay open**: the server check details no longer close every time the status refreshes.
- **Cipher choice**: Automatic (AES-GCM on CPUs with AES instructions, ChaCha20-Poly1305 on CPUs without them such as
  the Raspberry Pi 4) or a fixed cipher. Used by the built-in client and OpenSSH. The status shows which one and why.
- **Faster drop detection**: the built-in client's connection uses TCP keep-alives and, on Linux, a timeout for
  unacknowledged data, so a dead link is noticed within about 3 keep-alive intervals.
- **Latency alert**: a notification when the round trip stays above a set number of milliseconds for 5 checks in a
  row, and another when it is back to normal.

## Update 16: security review (OWASP Top 10)

The code was reviewed against each OWASP Top 10 category. Fixes:

- **Broken access control / sensitive data (A01, A02)**: credentials in the generated Caddyfile (DNS provider
  tokens, CrowdSec and other API keys, OAuth client secrets, token signing keys, bcrypt hashes) are now shown as
  `[redacted]` in the Review changes diff, in snapshot views and in Caddy's validation output. Only admins download
  the full Caddyfile or a host's Caddyfile with the real values. The line-by-line diff is shown only to users who
  can see every host (it covers all sites); others see the counts.
- **Authentication failures (A07)**:
  - Deleting a user, or changing their password, signs them out everywhere at once. Before, their sign-in kept
    working for up to 24 hours.
  - A role change takes effect on the user's next click (the role was copied into the sign-in before).
  - Deleting or renaming a user also removes or moves their two-factor setup, and a user can't be renamed to the
    superuser's name.
  - Sign-in takes the same time whether or not the user name exists, so names can't be discovered by timing.
  - The sign-in lockout can no longer be cleared by flooding it with made-up user names.
- **Cryptographic failures (A02)**: sign-in tokens are stored as SHA-256 hashes, so a copy of the database or a
  backup holds no usable sign-ins. **Everyone is signed out once** after this update.
- **Security misconfiguration (A05)**:
  - The web interface sends a Content-Security-Policy (only its own script and styles, no framing, no other
    sites), and API answers are marked `Cache-Control: no-store`.
  - The server has read and idle timeouts and a header size limit.
  - On Linux and macOS the data folder is now `0700`, and the database, config.yaml, Caddyfile, its applied copy,
    snapshots and `.basicauth` files are `0600` (existing files are tightened at start). Caddy runs as the same
    account, so nothing changes for it.
- **Injection / integrity (A03, A08)**: plugin module paths and versions are checked (a Go module path and a plain
  version only), so a stored plugin can't smuggle extra xcaddy flags or a local replacement into a build. The Go
  toolchain the Build Center downloads is verified against the Go checksum database before it is unpacked.
- **CSRF**: browsers that don't send `Sec-Fetch-Site` are now checked by their `Origin` header too.
- **Logging (A09)**: the audit log now names the deleted user, and notes when a password change signed a user out.

Reviewed and left as they are (documented in README → Security recommendations): the web interface uses plain
HTTP (publish it through Caddy with HTTPS or keep it on the LAN), the tunnel trusts the server's host key on first
use, the statistics token may be passed in the URL for tools that can't set headers, and the "test upstream"
button can reach any address (editors only, by design).

## Update 17: host block safety, Notes & Security, plugin quick picks, 2FA removal

- **Custom code can't split a host**: code that closes the host's block and opens another one (for example `}` and
  `example.com {` just before the host's last brace, even with the host's own address) is refused when saved, and
  the generator also checks that the host's top-level site blocks are exactly the ones its settings make. Custom
  code can't `import` a file (only a snippet by name), and a `{$NAME}` whose value holds braces, quotes or line
  breaks is refused (use `{env.NAME}`).
- The host editor's **Notes & Tags** tab is now **Notes & Security**.
- **Build Center quick picks**: "Select all feature plugins" adds every plugin CMDdy uses (caddy-l4,
  GeoIP, fail2ban, CrowdSec HTTP and L4, caddy-security, rate limits, remote host) plus the DNS provider set on the
  TLS page. "Select everything" also adds every DNS provider, and "Clear these" removes the supported ones.
- **Removing two-factor devices**: admins can remove the authenticator device of any user, their own included,
  without a code. Use **Remove 2FA device** on the Users page, or the admin button in your own Two-factor sign-in
  dialog. Each removal is in the audit log.

## Update 18: CMDdy, per-route access control, ports, services, Debian and OPNsense packages

**The project is now CMDdy.** The name people see is "CMDdy"; the program, service, settings, code and downloads
use `cmddy` in lower case (`cmddy.exe`, `cmddy-linux-amd64`, `cmddy-windows.zip`, `cmddy-linux.tar.gz`, the `cmddy`
service and account, `/etc/cmddy`, the `cmddy_session` cookie, `cmddy_` names in the generated Caddyfile).
Upgrading needs nothing:
- the existing database file in the data folder is renamed to `cmddy.db` on the first start (with its `-wal` and
  `-shm` files; nothing is deleted), and the earlier system-wide config folders are still read;
- host export files made by earlier builds still import, and browser preferences carry over;
- everyone signs in once more, because the session cookie has a new name;
- after the first **Apply**, the generated Caddyfile uses the new names (request history reads both until then).

Things to update by hand: Prometheus metrics are now named `cmddy_*` (update dashboards and alerts), new Statistics
API tokens start with `cmddy_` (existing tokens keep working), and the health check's User-Agent is
`cmddy-healthcheck/1`. New two-factor set-ups show "CMDdy" in the authenticator app (existing ones keep working).

### Routes
- The route dialog has the same tabs as the host editor: **General**, **Access Control**, **Notes** and
  **Advanced (Code)**.
- **Access Control** is inherited from the host by default. Choose "Use access control specific to this route" to
  give the route its own LAN-only and IP rules, IP access list, GeoIP, fail2ban, CrowdSec, rate limits and sign-in
  (forward auth, caddy-security or basic auth), filled in from the host's as a starting point. When any route has
  its own rules, every route and the rest of the host get their own copy of the right rules, so a request is
  checked by exactly the rules of the route that serves it. The host's maintenance and backend-down pages still
  apply. The route list shows "own access" and "notes" badges.
- **Notes** (no security tag or statistics options) are written as comments in the route's block.
- **Advanced (Code)** shows only the route's own block. Code added there stays inside it: the same checks as for
  hosts refuse code that closes the route's block or opens another one. In the host's Advanced (Code) tab route
  blocks are shown read-only, and code can only be added between routes, never inside one.
- Routes that used the old per-route forward auth are converted once to their own access control (the host's
  rules plus that provider), so they behave as before.

### Ports
- **Global Settings → Caddy → Listening ports** sets Caddy's main HTTP and HTTPS ports (empty = 80/443, or the
  installation's default from `http_port` / `https_port` in config.yaml). Hosts' port checkboxes, HTTP → HTTPS
  redirects, the unknown-host page, Layer 4 listeners and the SSH tunnel's suggested forwards and server check
  all follow them. Changing them needs an apply.

### Services and packages
- `cmddy --install-service` installs and starts CMDdy as a service on the system it runs on: a Windows service
  (automatic start, restarted on failure, log in `data\cmddy.log`), a systemd unit on Linux (own `cmddy` account,
  `CAP_NET_BIND_SERVICE` for ports 80/443, hardened sandbox), a launchd job on macOS, or an rc.d script on FreeBSD.
  It uses the given `--datadir`, `--config` and `--listen`, and creates `config.yaml` (printing the admin password)
  if there is none, since a service has no console. `cmddy --uninstall-service` removes it and keeps the data.
- **Debian / Ubuntu packages** (`cmddy-debian-amd64.deb`, `cmddy-debian-arm64.deb`): `/bin/cmddy`,
  `/etc/cmddy/config.yaml`, `/var/lib/cmddy`, a `cmddy` system account and a systemd service with the
  low-port capability. Upgrades keep the config and data; purge keeps `/var/lib/cmddy`.
- **OPNsense package** (`cmddy-opnsense-amd64.pkg`, FreeBSD 14 based releases): Caddy on ports 10080 and 10443
  (OPNsense keeps 80 and 443), data in `/var/db/cmddy`, config in `/usr/local/etc/cmddy`, an rc.d service started at
  boot, `configctl cmddy start|stop|restart|status`, and a Monit check that restarts it if it stops.
- `cmddy --init-config <path> [--http-port N --https-port N]` writes a new config.yaml with a random password.
- The web interface can use HTTPS: set `tls_cert_file` and `tls_key_file` in config.yaml.
- `build.sh` also builds FreeBSD amd64 and makes the packages with `packaging/mkpkg` (pure Go, so no dpkg or
  FreeBSD machine is needed).

### Consistent dialogs
- Confirmations and questions (delete, restore, switch binary, add a security tag, snapshot note, ...) use the
  app's own dialog instead of the browser's, with a red button for destructive actions. Escape or Cancel backs out.
- Every dialog with buttons keeps them in the footer pinned under the scrolling content.
- Dialog titles and buttons use the same wording everywhere: "Add host" / "Edit host: name", "Create ..." for new
  items and "Save ..." for changes.
- Form labels are linked to their fields, so clicking a label focuses the field and screen readers announce it.

### Security review
- A user allowed to edit only a host's **Routes** section can no longer change a route's access control or code
  (that needs the host's **Access Control** section too). Custom code on a host or route now also needs the Access
  Control section, because code can run before the access rules.
- A route's own access control is checked the same way as a host's (rate-limit zones, GeoIP mode, whitelists, ban
  policy, sign-in references), including routes in imported host files.
- The request history database is now readable only by CMDdy, like the main database.
- The FreeBSD `ping` health check uses the right timeout unit.

## Update 19: categories, sign-in options, API, firewall, languages and packages

Apply once after updating: generated comments and the firewall block changed. The database upgrades itself
(new tables for API tokens, passkeys and templates, new columns for the firewall settings).

### Pages by category
- **Certificates & TLS** merges the Certificate Center, the TLS / DNS-01 page and the Let's Encrypt settings:
  Certificates, ACME & DNS-01, Wildcards, Storage, Local CA.
- **Threat Blocking**: Overview (request tester), fail2ban (bans and rules), CrowdSec (decisions and connection),
  Web firewall, GeoIP. The fail2ban and CrowdSec settings moved here from Global Settings.
- **Monitoring & Alerts** (new): Health checks, Notifications, Statistics, Request history, Statistics API,
  Status page.
- **Settings** (was Global Settings): Caddy, HTTPS & unknown hosts, SSH tunnel, Web UI, Single sign-on, History &
  backup.
- Old links and bookmarks (`#/tls`, `#/settings/health`, ...) open the new place.
- The **host editor** uses the same categories: General, Routes, Certificates & TLS (L4 Matching for layer-4
  hosts), Access Control, Threat Blocking, Monitoring, Notes & Tags, Advanced. The **route editor** has General,
  Access Control, Threat Blocking, Notes, Advanced. Each tab holds sections only, no further tabs.
- Host permission sections are named the same way; request history now belongs to the Monitoring section.

### Certificates
- Certificates are renewed by Caddy and can be renewed on demand; expiry alerts warn before any certificate runs out.
- Let's Encrypt certificate lifetime: classic 90 days, the TLS server profile, or short-lived 6-day certificates.

### Sign-in and API
- **HTTPS web interface** by default, with a certificate from CMDdy's own local CA (download it from Settings →
  Web UI or `/ui-ca.crt`). Plain HTTP is redirected; `ui_tls: off` turns it off.
- **Passkeys** (WebAuthn) on My account, and "Sign in with a passkey" on the sign-in page.
- **Single sign-on** with OpenID Connect and SAML 2.0 providers: account creation, default role, allowed groups,
  group-to-role mappings.
- **API tokens** (`cmddy_pat_…`) with expiry and scopes, and an **OpenAPI 3.1** description at
  `/api/openapi.json`. My account → API reference lists every endpoint.
- Caddy's admin API is a **Unix socket** on Linux.

### Features
- **Web application firewall:** Coraza with the OWASP Core Rule Set (coraza-caddy plugin), globally, per host
  and per route: off, detect only or block, paranoia level, anomaly threshold, rule exclusions, extra directives.
- **Missing plugins:** Apply lists features the running Caddy can't do and offers to build a Caddy with the
  plugins, or to apply without them (settings kept). A large dashboard warning stays until they run.
- **Template library** with built-in and your own host and route templates; export and import single
  templates, a selection or the whole library.
- **Live traffic** on the dashboard: requests per second, in flight, connections and bandwidth every second.
- **12 languages:** English, French, German, Italian, Spanish, Dutch, Polish, Russian, Chinese, Japanese,
  Korean and Hindi, picked on the sign-in page or My account (follows the browser by default).

### OPNsense
- **Services → CMDdy (Caddy)** page with status, Start/Stop/Restart and Open CMDdy; CMDdy is listed with the
  other services (Lobby dashboard, System → Diagnostics → Services).

### Packages and builds
- **RPM** (Fedora, RHEL, Rocky, AlmaLinux, openSUSE), **Arch Linux** and **Alpine** packages, built by
  `build.sh` with `packaging/linuxpkg` (nfpm). Standard locations: `/usr/bin/cmddy`, `/etc/cmddy/config.yaml`,
  `/var/lib/cmddy`, a systemd unit (with sysusers) or an OpenRC script, docs and licenses under `/usr/share`.
  The install creates the `cmddy` account, gives it the data folder, and lets Caddy bind ports 80 and 443
  (`CAP_NET_BIND_SERVICE`). Removing a package keeps the config and data.
- `cmddy --install-service` also supports **OpenRC** (Alpine, Gentoo).
- **Docker image** (`Dockerfile`) with a stock Caddy, running as an unprivileged account with `/data` as the
  volume, and an example **compose file** (`packaging/docker/compose.yaml`). `CMDDY_ADMIN_PASSWORD` sets the
  first password.
- **Flatpak** manifest (`packaging/flatpak/`) for a per-user desktop install.
- The Debian and OPNsense packages hand a data folder copied in by hand to the `cmddy` account.
- README: installation for every platform, a usage guide, every command-line option, and screenshots.

## Update 20: app templates, tidier Sites & Routes, listener and upstream tables

### Templates
- The host editor's presets are now **built-in host templates** (52 apps), grouped by category in the
  Template library and in the new **New host from a template** picker. Templates that need routes (Nextcloud,
  Matrix) create them with the host; `{{first_hostname}}` fills in the host's first name.
- The preset dropdown is gone from the host editor. The duplicate generic built-ins (Home Assistant,
  Jellyfin / Emby, Proxmox, Nextcloud, Static website) were replaced by the app templates.

### Sites & Routes
- Each host shows only **Stats**, **Edit** and a **⋯ menu** (enable/disable, maintenance, move, Caddyfile,
  export, save as template, duplicate, delete). The page header shows **+ Add Host** and a ⋯ menu (new host
  from a template, validate, apply, import, export, template library).
- Bulk actions: **Maintenance on** and **Maintenance off**.
- Hosts with nested routes show a route count badge.

### Host and route editors
- Every option on the General, Certificates & TLS, Monitoring and Notes & Tags tabs is in a titled section;
  the route editor's Notes tab too.
- The L4 Matching tab is gone: the match protocol is in General and the other L4 options in their own section.
- **Listeners table:** enabled, scheme (HTTP/HTTPS, or TCP/UDP/TCP + UDP for layer-4 hosts) and port per row.
  Extra ports can now be plain HTTP (`http:8080`) as well as HTTPS, and layer-4 ports can mix transports.
- **Load balancer section:** policy (with cookie/header/query name), retries, retry window and interval, passive
  health (max fails, fail duration) and an **upstreams table** (enabled, scheme or transport, host, port).
- The API still accepts the old fields (`port_80`, `custom_ports`, `dest_host`...); setting them without
  `listeners`/`upstreams` replaces the tables.

### Certificates
- Certificates in storage show the first 4 hosts, then a **+N more** badge that opens the details, where the
  hosts are listed as badges.

## Round 22: L4 transport, row notes, wildcards, template list

### Host editor
- **Layer-4 hosts use one transport** for every listening port and upstream. It is picked in a **Transport**
  dropdown next to **Match protocol** (TCP, UDP or TCP + UDP), and the scheme column is gone from both tables
  for L4 hosts. TCP + UDP listens on both and dials upstreams over TCP. HTTP, static and custom hosts keep their
  per-row scheme. The API forces every L4 row to the host's `l4_protocol`.
- **Notes on the listeners and upstreams tables:** each row has a one-line note (up to 128 characters), saved
  as `note` on the row. For HTTP listeners the old hint ("Caddy's HTTPS port"...) is the note's placeholder.

### Certificates & TLS
- The **ACME & DNS-01** tab comes first, then **Certificates**.
- The wildcard table shows the first 4 hosts, then a **+N more** badge that opens the same certificate details
  dialog, with every host listed as a badge.

### Template library
- Templates are listed in rows like the Sites & Routes host list (no reordering): name, badges (built in,
  host type, route count), description and variables, with **Use**, **Edit / Copy & edit** and a **⋯** menu
  (Export, Delete). The text filter stays, with a category and a host/route filter (remembered per browser).
- The template editor has a **Fields reference** tab listing the template options and the host and route
  fields, with a short description of each and a filter.

## Round 23: fuller imports, plugin gating, strict inputs, built-in help

### Importing
- **Caddyfile import** reads snippets with arguments (`{args[0]}`, `{args.0}`), one-line blocks and named
  matchers. It now converts load balancing (`lb_*`, `max_fails`, `fail_duration`), `health_uri`, `header_up` /
  `header_down`, `tls_insecure_skip_verify`, `handle` / `handle_path` / `route` into routes, `uri strip_prefix`,
  `tls internal`, custom certificate files and TLS versions, `basic_auth` (becomes a basic auth group),
  `not remote_ip private_ranges` + `abort` (becomes LAN only), other `remote_ip` / `client_ip` filters (become the
  host's IP filter), `*.domain` sites split by `@x host` matchers (one host per name), and the global `layer4`
  app (becomes Layer 4 hosts). Global options are listed with where that setting lives in CMDdy. A site that
  can't be represented exactly becomes a custom host with its original directives, and the note names them.
- **Nginx Proxy Manager import** now also brings 404 hosts, access lists (an IP access list, plus a basic auth
  group with the users when the SQLite file is used), certificate notes (DNS challenge provider, wildcard, custom
  certificate), forward paths (`10.0.0.2/app`), and the advanced config's `proxy_set_header`, `add_header` and
  `proxy_hide_header` lines. Other nginx lines are kept in the host's notes. Streams become one Layer 4 host per
  transport.
- Access lists and basic auth groups from an import are created once and reused by name. The preview shows them,
  and never sends passwords or hashes to the browser.

### Missing plugins
- Every option that needs a plugin is disabled when the running Caddy lacks it, unless it is already on (so it
  can be turned off): the web firewall (global and per host or route), fail2ban and CrowdSec switches, global and
  per-host rate limits, and caddy-security portals and policies.
- Section titles carry the **Needs …** badge, and tabs whose feature needs a missing plugin show a marker dot
  (Access Control and Threat Blocking).
- The Build Center lists **Coraza WAF** (`github.com/corazawaf/coraza-caddy/v2`) in its quick picks and in the current binary's plugin badges.

### Input checks
- Ports accept only digits from 1 to 65535. Host name and IP fields refuse spaces and characters that can never
  be valid as you type, and hostname lists, domains, IP lists, CIDR ranges, emails and URLs are checked. An invalid
  field is outlined, explains the problem, and stops Save until it is fixed.

### Help
- A **Help** page in the sidebar with a built-in Markdown viewer: contents, back, search across all documents,
  and an address for every document and heading (`#/help/docs/layer4.md#match-protocols`). Relative links between
  documents and images work in the app and on GitHub. Only `README.md`, `README-linux.md`, `CHANGES.md` and
  `docs/` are served, and Markdown can't add HTML.
- New documents in `docs/`: getting started, design, sites and hosts, routes, Layer 4, templates, access control,
  threat blocking, certificates, monitoring, Build Center, importing, settings, users, using the Caddyfile without
  CMDdy, CMDdy's security, Caddy security practices (with where to set each in CMDdy), examples and
  troubleshooting.
- The README and the help explain that CMDdy is not a web server or proxy but a Caddyfile generator and Caddy
  supervisor, and that its Caddyfile can run on any Caddy with the right plugins.
- Screenshots in `docs/screenshots` were taken again from the current interface.
