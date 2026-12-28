# Features

What CMDdy can do, by area. Each section links to the page that explains it in detail.

## Project status

CMDdy is in **beta**. The table shows how well each area is checked today. "Automated tests" means the CI
workflow exercises it (started by hand); "limited tests" means some unit tests but no end-to-end coverage;
"experimental" means it has not been verified on the real target and may not work.

| Area | Status | How it is checked |
| --- | --- | --- |
| Caddyfile generation (hosts, routes, TLS, access control) | Beta, automated tests | Unit tests, then `caddy adapt --validate` with stock and plugin Caddy builds in CI |
| Password sign-in, sessions, CSRF, lockout, TOTP, API tokens | Beta, automated tests | Unit and HTTP-level tests |
| Permissions (roles, groups, tags) | Beta, automated tests | Every API route is checked for sign-in and read-only limits |
| OpenID Connect single sign-on | Beta, limited tests | Uses `go-oidc`; tested against a fake identity provider |
| SAML single sign-on | Beta, limited tests | Uses `crewjam/saml`; no automated end-to-end test yet |
| Passkeys (WebAuthn) | Beta, limited tests | Uses `go-webauthn`; no automated end-to-end test yet |
| Threat blocking (fail2ban, CrowdSec), web firewall, Layer 4 | Beta, limited tests | Generated config validated with Caddy; integrations tested manually |
| Monitoring, notifications, statistics, request history | Beta, limited tests | Unit tests |
| Tunnels (SSH, WireGuard, CMDdy Agent) | Beta, automated tests | End-to-end tests send HTTP, HTTPS, HTTP/3 and UDP through real agents |
| Build Center, importer | Beta, limited tests | Unit tests; real builds tested manually |
| Windows (x64), Linux, Docker, .deb, .rpm, Arch, Alpine packages | Beta | Built in CI; installed and run by hand |
| Windows on ARM, macOS, Flatpak, OPNsense | **Experimental** | Built only; not run on the target system |

## Screenshots

| | |
| --- | --- |
| ![Dashboard with live traffic and backend health](screenshots/dashboard.png) | ![Sites & Routes](screenshots/sites.png) |
| **Dashboard:** Caddy status, live traffic, backend health | **Sites & Routes:** every host, its badges and traffic |
| ![Host editor, Threat Blocking tab](screenshots/host-editor.png) | ![Certificates & TLS](screenshots/certificates-tls.png) |
| **Host editor:** the same categories as the app pages | **Certificates & TLS:** ACME, Let's Encrypt profile, DNS-01 |
| ![Threat Blocking](screenshots/threat-blocking.png) | ![Monitoring & Alerts](screenshots/monitoring.png) |
| **Threat Blocking:** test a request, bans, CrowdSec, firewall | **Monitoring & Alerts:** health checks, notifications, status page |
| ![Request history](screenshots/request-history.png) | ![Build Center](screenshots/build-center.png) |
| **Request history:** every request, searchable | **Build Center:** build Caddy with the plugins you need |
| ![Template library](screenshots/templates.png) | ![API tokens](screenshots/api-tokens.png) |
| **Templates:** reusable hosts and routes | **API tokens** and the built-in API reference |
| ![Built-in help](screenshots/help.png) | ![Local DNS](screenshots/local-dns.png) |
| **Help:** the full documentation, built in and searchable | **Local DNS:** host overrides on Pi-hole, AdGuard Home, OPNsense, Technitium, UniFi, OpenWrt |
| ![Dynamic DNS](screenshots/dynamic-dns.png) | ![Error Pages](screenshots/error-pages.png) |
| **Dynamic DNS:** public IP lookups and DDNS updaters | **Error Pages:** custom 401/403/404/429 and unknown-host pages |
| ![Tunnels](screenshots/tunnels.png) | ![A tunnel agent's ports and status](screenshots/tunnel-agent.png) |
| **Tunnels:** serve sites without a public IP through your own servers | **Manage an agent:** each port, where it leads and what is wrong |
| ![Web firewall](screenshots/web-firewall.png) | ![Client Certificates](screenshots/client-certificates.png) |
| **Web Firewall (WAF):** Coraza with the OWASP Core Rule Set | **Client Certificates:** your own CA for mutual TLS |

## Hosts and routes (Sites & Routes)

- **Host types:** reverse proxy, static site, custom Caddyfile block, and Layer 4 (TCP/UDP) hosts (Layer 4 needs
  the caddy-l4 plugin). Unknown hostnames can get Caddy's default, a 404, a redirect, no response or custom HTML.
- **Ordered list:** hosts are applied in list order. Drag cards or use the arrows to reorder.
- **Per-host cards:** requests, bandwidth, errors, latency, last access and backend state. The top 3 sites by
  requests, bandwidth, errors and latency are shown above the list.
- **Per-host settings:** colour, notes and several security tags. Hosts can be enabled, disabled, duplicated,
  filtered, exported (Caddyfile or portable `.host.json`) and imported.
- **Bulk actions:** enable, disable, add or remove a tag, change health check settings, export or delete many
  hosts at once.
- **Pending changes:** a saved edit that hasn't been applied is marked Pending. One Apply sends every change. Apply
  first shows a review with the hosts that changed, a line-by-line Caddyfile diff (changed words highlighted), and whether Caddy accepts it.
- **Routes:** each host can have path routes. Routes can be disabled without deleting them.
- **Proxy options:** each forwarding header is a separate option (Host, X-Real-IP, X-Forwarded-For/Proto/Host/
  Port/Prefix, Forwarded). There are also extra request and response headers, WebSocket/streaming, skipping
  upstream TLS verification, and keeping long connections open through a reload (`stream_close_delay`).
- **Listeners and upstreams as tables:** each listening port has its own scheme (HTTP or HTTPS; TCP, UDP or
  both for layer-4 hosts) and can be switched off without deleting it. Each upstream has its own scheme, host and
  port, so several upstreams with different ports load-balance in one host.
- **Load balancing:** policy (round robin, least connections, first available, client IP hash, cookie or
  header stickiness and more), retries, retry window and passive health (mark an upstream down after failures).
- **Test upstreams:** checks that the addresses you typed answer, before you save.
- **Advanced (Code):** add your own Caddyfile lines inside a host's block. The lines are checked so they can't
  break out of that block. "Show where each line comes from" explains every generated line.
- **App templates:** about 50 built-in host templates for common apps, grouped by type. They fill in ports,
  WebSockets, health checks, paths that must skip sign-in, and create required routes such as Matrix's
  `.well-known` with the host. Examples include Jellyfin, Plex, Home Assistant, Nextcloud, Immich, Vaultwarden,
  Grafana, Proxmox, UniFi, Matrix, Gitea/Forgejo, Paperless-ngx, the *arr apps, MeshCentral, RustDesk and
  Headscale. Use them from **Sites & Routes → ⋯ → New host from a template** or the Template library.
- **Layer 4 matching:** match by TLS/QUIC SNI and ALPN, HTTP Host, SSH, RDP, PostgreSQL, OpenVPN, WireGuard, DNS,
  SOCKS4/5, XMPP, Winbox, PROXY protocol, regex or a custom matcher. Layer 4 hosts support TCP, UDP or both,
  sending a PROXY protocol header upstream, shared ports and routes.
- **Import:** bring in existing sites from a Caddyfile (snippets, matchers, routes, basic auth, IP rules, load
  balancing, wildcard sites and the `layer4` app), or from Nginx Proxy Manager's `database.sqlite` or API JSON
  (proxy hosts, locations, redirections, 404 hosts, streams, access lists with their users, and certificate
  settings). Anything that can't be converted exactly is kept as custom code with a note. Everything is shown for
  review first, and imported hosts start disabled. See [Importing](importing.md).


More: [Sites and hosts](sites-and-hosts.md), [Routes](routes.md), [Layer 4 hosts](layer4.md), [Templates](templates.md) and [Importing](importing.md).

## Certificates & TLS

- **Certificate source per host:** automatic (ACME), Caddy's internal CA, your own files, or off. You can also
  choose allowed TLS versions, Force HTTPS, and per-host HSTS.
- **ACME:** Let's Encrypt (production or staging) or ZeroSSL, with a choice of Let's Encrypt certificate
  lifetime (classic 90 days, the TLS server profile, or short-lived 6-day certificates). Caddy renews
  certificates automatically; CMDdy warns before any certificate expires and can renew one on demand. With no ACME email or DNS provider set, or with
  "local certificates only", Caddy never contacts a public CA and uses its local CA instead.
- **DNS-01 and wildcard certificates:** 31 providers, including Cloudflare, Route 53, Azure, Google Cloud DNS,
  Hetzner, OVHcloud, Gandi, GoDaddy, IONOS, deSEC, PowerDNS and RFC 2136. Each
  needs its caddy-dns plugin. Direct subdomains share the wildcard certificate.
- **Certificates & TLS page:** tabs for Certificates, ACME & DNS-01, Wildcards, Storage and the Local CA. It
  lists every certificate in Caddy's storage, with names, issuer, key type, expiry, renewal
  status and the hosts that use it. Export a certificate, or a key (admins only, logged in the audit log).
  Re-issue a certificate (the old one is kept), and export the local CA root for your devices.
- **Why a certificate is not issued:** hostnames without a certificate show as Obtaining or Not issued, with
  Caddy's last ACME error (secrets removed) under the status. Certificates that are not renewing show it too.


More: [Certificates and TLS](certificates-tls.md).

## Access control

- **Per host:** LAN only, IP allow or block lists, GeoIP country filters, forward auth, basic auth, or a
  caddy-security policy.
- **Forward auth providers** with presets for Authentik, Authelia, VoidAuth, Tinyauth and oauth2-proxy, and
  OIDC providers such as Keycloak, Kanidm, Zitadel and Pocket ID through a proxy. Providers support pass-through
  paths and health checks. While a sign-in server is down, protected hosts show a "sign-in unavailable" page
  (503) instead of an error.
- **Basic auth groups:** users are stored inline (bcrypt) or in a `.basicauth` file you can edit in the browser.
- **IP access lists:** named, ordered allow/deny rules (IP, CIDR, LAN, list files, hostnames), first match wins.
- **caddy-security:** a sign-in portal with local accounts and OAuth/OIDC providers (Google, GitHub, GitLab,
  Microsoft Entra ID, Okta, Discord, AWS Cognito, Nextcloud, generic OIDC and more). A host set to use it fails
  closed if the plugin is missing.
- **Rate limits** (caddy-ratelimit): global zones keyed by client IP, hostname, header or path, with per-host
  overrides.
- **"Why was this blocked?"** (Dashboard widget, Threat Blocking page and request history) walks a host's rules in Caddy's order for a given IP, path, method and country (or a recorded request) and tells you which rule
  decides, down to the backend's own response.


More: [Access control](access-control.md).

## Threat blocking

- **Built-in fail2ban-style engine:** reads Caddy's access logs and bans addresses that fail too often. You set
  the failure codes and paths, counting window, ban length, longer bans for repeat offenders, a whitelist, and
  "never ban LAN". Bans can cover every host or just one, and hosts can have their own rules. External fail2ban
  ban files are also supported.
- **CrowdSec:** a bouncer per host (HTTP and Layer 4), with connection test, decision list, IP lookup, adding and
  removing decisions, and whitelists.
- **Web application firewall:** Coraza with the OWASP Core Rule Set (coraza-caddy plugin) blocks SQL injection,
  cross-site scripting, path traversal and other attacks. Set it globally, per host or per route: off,
  detect only (log) or block, with paranoia level, anomaly threshold, rule exclusions and extra SecLang
  directives.
- **Firewall events and false-positive tuning:** each request the firewall scored, with the rules that matched,
  the matched part of the request and why it was blocked. **This was a false positive** adds the narrowest
  exclusion (host, path prefix, variable).
- **GeoIP country and province filters** per host and route, with the DB-IP or MaxMind database.
- **Threat Blocking page:** tabs for Overview (request tester), fail2ban (bans and rules), CrowdSec
  (decisions and connection), Web firewall and GeoIP. Active bans show time left, unban, manual bans, ban
  history and addresses close to a ban.


More: [Threat blocking](threat-blocking.md).

## Monitoring & Alerts: health, uptime and maintenance

- **Backend health checks:** TCP, ping, or HTTP(S) with an expected status and body text. Global defaults with
  per-host overrides.
- **Backend down page:** after a configurable time, visitors get a clean 503 page instead of a proxy error. It
  switches on and off without a reload.
- **Maintenance mode** per host: a 503 page with Retry-After and your message. It can be scheduled to start and
  end, and bypass addresses still reach the site. Backend alerts are muted while it is on.
- **Public status page:** chosen services, with public names, shown as operational, degraded, outage or
  maintenance, with uptime. Caddy serves it as a static file, so nothing of CMDdy is exposed.


More: [Monitoring and alerts](monitoring.md).

## Statistics, logs and history

- **Live traffic:** requests per second, requests in flight, connections and bandwidth, updated every second
  over a WebSocket, with the last five minutes charted.
- **Dashboard:** Caddy status, CPU, requests per second, latency, memory, goroutines and GC with sparklines,
  plus tiles for hosts, requests, response time, certificates, threat blocking, backend health and the SSH
  tunnel. It has pprof downloads and auto-refresh.
- **Per-host statistics:** requests, error rate, bandwidth, response time, uptime and outages. Charts cover the
  last hour, 24 hours, 3 months and 2 years, and older data is condensed automatically.
- **Request history:** each request with host, client IP, country, method, path, status, size, time, upstream,
  user and outcome (permitted, or blocked and by what). Search, charts, top lists, and CSV/JSONL export. Kept in a
  separate database, with configurable retention.
- **Logs page:** the last 5,000 Caddy and supervisor lines, live, filterable and downloadable.
- **Audit log** of changes, sign-ins and key exports.
- **Configuration history:** every Apply is saved (last 30). View diffs and restore.
- **Full backup:** one zip with the database, config, Caddyfile, auth and ban files, and certificates.
- **Selective restore:** upload a full backup from this or another kind of system and pick the parts to use.
- **Statistics API:** `/api/stats` in the automation API (personal tokens), plus an optional global read-only
  key with an IP allow list and selectable groups for Home Assistant, Grafana or Homepage. Also available in
  **Prometheus** text format at `/api/stats/metrics`.


More: [Monitoring and alerts](monitoring.md) and [Application settings](settings.md#history--backup).

## Notifications

- Channels built on the notify library: webhook, raw HTTP request, ntfy, Discord, Slack, Telegram, Microsoft
  Teams, Matrix, Pushover, email (SMTP, SendGrid, Mailgun, Amazon SES), SMS (Twilio, Plivo), PagerDuty and more.
- Each channel has its own events, thresholds, notes, colour and delivery history (kept 30 days by default).
- Events: backend down or up, sign-in server down or up, certificate expiry, new bans, Caddy crashes, failed
  applies, Caddyfile changed outside the app, server-error spikes, maintenance start and end, and SSH tunnel
  drops.


More: [Monitoring and alerts](monitoring.md).

## Caddy process and Build Center

- **Supervision:** starts Caddy on launch, restarts it after a crash with back-off, and reloads or restarts as
  needed. Every start and apply validates the Caddyfile first and rolls back if Caddy rejects it.
- **Caddyfile guard:** if another program edits the Caddyfile, the change is saved aside, the expected file is
  restored, and you are notified.
- **Build Center:** builds a custom Caddy with the plugins you pick (caddy-l4, GeoIP, fail2ban, CrowdSec,
  caddy-security, rate limits, remote-host, DNS providers) for the system CMDdy runs on. If Go or xcaddy
  are missing, they are downloaded into the data folder. You can switch between builds, and roll back
  automatically if one fails.
- **Plugin awareness:** features that need a plugin the running Caddy lacks are greyed out with a "Needs
  <plugin>" badge in the section title or next to the option, and tabs for those features carry a marker. An
  option that is already on stays editable so it can be turned off.
- **Missing plugins on Apply:** if the configuration uses features the running Caddy can't do (for example a
  DNS provider or CrowdSec without its plugin), Apply lists the missing plugins and offers to **build a Caddy
  with them** in one click, or to **apply without those features**. Your settings are kept, only left out of
  the running Caddyfile, and a large warning stays on the dashboard until a Caddy with the plugins runs.


More: [Build Center and plugins](build-center.md).

## Tunnels (no public IP needed)

A server with a public address listens on ports 80/443 (or any others) and sends each connection through a tunnel
to Caddy at home. CMDdy connects out to that server, so nothing has to be opened at home.

- **Tunnel types:**
  - **Native SSH:** CMDdy's own SSH client; carries TCP and needs nothing installed on the server. The system
    OpenSSH or PuTTY plink can be used instead.
  - **WireGuard (SSH Controlled):** CMDdy logs in over SSH and starts a small agent there. Carries TCP and UDP, so
    HTTP/3 and UDP hosts work. No root or TUN device needed.
  - **CMDdy Agent:** a service you install once on one or more servers (Linux, Windows, macOS, FreeBSD), connected
    with **WireGuard** (TCP and UDP) or a **WebSocket** (TCP, for networks that block UDP or behind a proxy).
- **Shared agents:** several separate CMDdy instances can use one server on the same ports; web traffic goes to the
  instance that serves the hostname, for HTTP, HTTPS and HTTP/3.
- **Real visitor addresses:** each visitor's IP is passed to Caddy with the PROXY protocol, so IP rules, GeoIP, bans,
  rate limits and logs see the real visitor (not for UDP or the system SSH clients).
- **Locked to your CMDdy:** both ends check each other's keys, made for each agent; no passwords on the agent.
- **Live agent status:** connected, partial or failed, with every port, where it leads and what is wrong with it.
  **Reconnect** retries one agent at once.
- **On/off switch.** The tunnel only connects once Caddy is listening, and pauses if Caddy stops.
- **Checks:** a round-trip and a check that Caddy answers run through the tunnel; it reconnects by itself, and
  Monitoring shows uptime, round trip, failed checks, traffic and drop history. With SSH, CMDdy also confirms on
  connect that each forwarded port listens where it should and explains how to fix it if not.


More: [Application settings](settings.md#tunnels).

## Users and sign-in

- Roles (admin, editor, viewer) and groups with per-area access levels (none, view, edit).
- Host access by security tag, optionally limited to parts of a host.
- **Two-factor sign-in** (TOTP authenticator apps) with recovery codes. Admins can reset it.
- **Passkeys** (WebAuthn): sign in with Windows Hello, Touch ID, Android, iOS or a security key, without a
  password. Each user manages their own on the My account page.
- **Single sign-on:** OpenID Connect (Authentik, Keycloak, Entra ID, Google, Okta, Pocket ID and others) and
  SAML 2.0 providers, with automatic account creation, a default role, allowed groups and group-to-role
  mappings.
- **API tokens and REST API:** personal tokens (`cmddy_pat_…`) with an expiry and scopes (read-only,
  read-write, admin), sent as `Authorization: Bearer`. The full API is described by an OpenAPI 3.1 document
  at `/api/openapi.json`, and the API reference tab on My account shows every endpoint with examples.
- **HTTPS web interface by default:** CMDdy's own local CA issues the web interface certificate (download the
  CA from Settings → Web UI to trust it), or use your own certificate files.
- Sign-in lockout after repeated failures, CSRF protection, frame protection and request size limits.
- Sign-in tokens are stored only as SHA-256 hashes. Changing a user's password or deleting the user signs them out
  everywhere, and a role change takes effect on their next click.
- Credentials in the Caddyfile (DNS tokens, API keys, client secrets, signing keys, password hashes) are shown as
  `[redacted]` in diffs and snapshots, and in exports by anyone who isn't an admin.
- A Content-Security-Policy on the web interface, and secret files in the data folder readable by the service
  account only (Linux and macOS).


More: [Users and permissions](users-permissions.md) and [CMDdy's own security](security.md).

## Usability

- **Colour themes:** sixteen named light and dark themes (or System, following the operating system), picked in
  My account and saved per user.
- Setup guide for new installs, responsive layout from phones to desktops, collapsible sidebar, and durations
  entered as text (`90s`, `1h30m`, `30d`).
- **Strict inputs:** ports accept only 1–65535, hostname and IP fields refuse spaces and invalid characters as you
  type, and emails, URLs and IP lists are checked before Save.
- **Built-in help:** a Help page with the full documentation, searchable, with a link for every page and heading.
- **Pages by category:** Access Control, Threat Blocking, Certificates & TLS, Monitoring & Alerts and Settings,
  each with at most a handful of tabs. The host and route editors use the same categories, so a host's
  setting is found under the same name as the global one.
- **Template library:** built-in and your own templates for hosts and routes (about 50 apps such as Home
  Assistant, Nextcloud, Jellyfin, Proxmox, grouped by category), with variables. A host template can carry
  routes, which are created with the host. Save any host or route as a template, and export or import
  single templates, a selection or the whole library as JSON.
- **12 languages:** English, Français, Deutsch, Italiano, Español, Nederlands, Polski, Русский, 中文, 日本語,
  한국어 and हिन्दी. The language follows the browser and can be changed on the sign-in page or My account.
- **Caddy admin API on a Unix socket** (Linux, macOS, BSD, Windows 10 1803+), so other local users and processes can't reconfigure Caddy.

More: [Using the Help page](help-viewer.md) and [Templates](templates.md).
