# CMDdy

[![CI](https://github.com/Cerothen/CMDdy/actions/workflows/ci.yml/badge.svg)](https://github.com/Cerothen/CMDdy/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Cerothen/CMDdy/actions/workflows/codeql.yml/badge.svg)](https://github.com/Cerothen/CMDdy/actions/workflows/codeql.yml)
![Status: beta](https://img.shields.io/badge/status-beta-orange)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

> **Beta software.** CMDdy is young and has not had an independent security review. It holds certificate keys,
> DNS API tokens and admin sign-ins, so keep its web interface off the public internet, keep backups private,
> and check the [feature status](#project-status) before you rely on a feature. Report security issues privately
> as described in [SECURITY.md](SECURITY.md).

CMDdy is a self-hosted web app that runs, configures and watches the [Caddy](https://caddyserver.com)
web server for you. You manage reverse-proxy hosts, certificates, access control, threat blocking, health checks
and statistics in a browser. CMDdy writes the Caddyfile, checks it with Caddy before every change, and
keeps Caddy running.

> **CMDdy is not a web server or a reverse proxy.** It never handles your visitors' traffic itself. It is an
> **advanced Caddyfile generator and Caddy server supervisor**:
>
> - it **builds** the Caddy server binary with the standard Caddy tooling (Go and `xcaddy`), with the plugins
>   you choose;
> - it **generates** the Caddy configuration (a plain, readable Caddyfile) and has Caddy validate it before use;
> - it **runs, monitors and manages** the Caddy process: reloads, crash restarts, rollbacks, logs and statistics.
>
> Caddy does the serving and proxying. Because the output is an ordinary Caddyfile, you can also use CMDdy only
> to generate a Caddyfile and run that file **fully standalone** with a Caddy you got somewhere else (a
> distribution package, caddyserver.com or a Docker image), as long as it has the plugins the file uses. See
> [Using the Caddyfile without CMDdy](docs/standalone-caddyfile.md).

**Documentation:** the full help is in [docs/index.md](docs/index.md), and is also built into the app (the
**Help** page in the sidebar).

It is a single executable with the web interface built in. It needs no database server and no C compiler,
and it keeps everything it stores in one data folder. Packages are available for Debian/Ubuntu, Fedora/RHEL,
openSUSE, Arch Linux, Alpine and OPNsense, plus a Docker image and a Flatpak.

The interface is available in English, French, German, Italian, Spanish, Dutch, Polish, Russian, Chinese,
Japanese, Korean and Hindi.

> **Not affiliated with the Caddy project.** CMDdy is an independent tool that uses Caddy. See
> [Disclaimers](#disclaimers) and [Trademarks](#trademarks).

---

## Screenshots

| | |
| --- | --- |
| ![Dashboard with live traffic and backend health](docs/screenshots/dashboard.png) | ![Sites & Routes](docs/screenshots/sites.png) |
| **Dashboard:** Caddy status, live traffic, backend health | **Sites & Routes:** every host, its badges and traffic |
| ![Host editor, Threat Blocking tab](docs/screenshots/host-editor.png) | ![Certificates & TLS](docs/screenshots/certificates-tls.png) |
| **Host editor:** the same categories as the app pages | **Certificates & TLS:** ACME, Let's Encrypt profile, DNS-01 |
| ![Threat Blocking](docs/screenshots/threat-blocking.png) | ![Monitoring & Alerts](docs/screenshots/monitoring.png) |
| **Threat Blocking:** test a request, bans, CrowdSec, firewall | **Monitoring & Alerts:** health checks, notifications, status page |
| ![Request history](docs/screenshots/request-history.png) | ![Build Center](docs/screenshots/build-center.png) |
| **Request history:** every request, searchable | **Build Center:** build Caddy with the plugins you need |
| ![Template library](docs/screenshots/templates.png) | ![API tokens](docs/screenshots/api-tokens.png) |
| **Templates:** reusable hosts and routes | **API tokens** and the built-in API reference |
| ![Built-in help](docs/screenshots/help.png) | ![Local DNS](docs/screenshots/local-dns.png) |
| **Help:** the full documentation, built in and searchable | **Local DNS:** host overrides on Pi-hole, AdGuard Home, OPNsense, Technitium |
| ![Dynamic DNS](docs/screenshots/dynamic-dns.png) | ![Error Pages](docs/screenshots/error-pages.png) |
| **Dynamic DNS:** public IP lookups and DDNS updaters | **Error Pages:** custom 401/403/404/429 and unknown-host pages |

---

## Contents

- [Screenshots](#screenshots)
- [Project status](#project-status)
- [Documentation](docs/index.md)
- [Features](#features)
- [Supported systems](#supported-systems)
- [Installation](#installation)
  - [Windows](#windows)
  - [Linux](#linux)
  - [Docker](#docker)
  - [Flatpak](#flatpak)
  - [macOS (experimental)](#macos-experimental)
  - [OPNsense](#opnsense)
  - [Building from source](#building-from-source)
- [First start](#first-start)
- [Using CMDdy](#using-cmddy)
- [Upgrading](#upgrading)
- [Configuration](#configuration)
  - [Command-line options](#command-line-options)
  - [config.yaml](#configyaml)
  - [The data folder](#the-data-folder)
  - [Network ports](#network-ports)
- [Security recommendations](#security-recommendations)
- [SSH tunnel: remote server setup](#ssh-tunnel-remote-server-setup)
- [Troubleshooting](#troubleshooting)
- [Third-party software and services](#third-party-software-and-services)
- [Disclaimers](#disclaimers)
- [Trademarks](#trademarks)
- [License](#license)

---

## Project status

CMDdy is in **beta**. The table shows how well each area is checked today. "Automated tests" means the CI
workflow exercises it on every change; "limited tests" means some unit tests but no end-to-end coverage;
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
| Build Center, importer, SSH tunnel | Beta, limited tests | Unit tests; real builds and tunnels tested manually |
| Windows (x64), Linux, Docker, .deb, .rpm, Arch, Alpine packages | Beta | Built in CI; installed and run by hand |
| Windows on ARM, macOS, Flatpak, OPNsense | **Experimental** | Built only; not run on the target system |

---

## Features

### Hosts and routes (Sites & Routes)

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
  first shows a review with the hosts that changed, a line-by-line Caddyfile diff, and whether Caddy accepts it.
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
  review first, and imported hosts start disabled. See [Importing](docs/importing.md).

### Certificates & TLS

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

### Access control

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

### Threat blocking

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
- **GeoIP country filters** per host and route, with the DB-IP or MaxMind country database.
- **Threat Blocking page:** tabs for Overview (request tester), fail2ban (bans and rules), CrowdSec
  (decisions and connection), Web firewall and GeoIP. Active bans show time left, unban, manual bans, ban
  history and addresses close to a ban.

### Monitoring & Alerts: health, uptime and maintenance

- **Backend health checks:** TCP, ping, or HTTP(S) with an expected status and body text. Global defaults with
  per-host overrides.
- **Backend down page:** after a configurable time, visitors get a clean 503 page instead of a proxy error. It
  switches on and off without a reload.
- **Maintenance mode** per host: a 503 page with Retry-After and your message. It can be scheduled to start and
  end, and bypass addresses still reach the site. Backend alerts are muted while it is on.
- **Public status page:** chosen services, with public names, shown as operational, degraded, outage or
  maintenance, with uptime. Caddy serves it as a static file, so nothing of CMDdy is exposed.

### Statistics, logs and history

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
- **Statistics API:** `/api/stats` in the automation API (personal tokens), plus an optional global read-only
  key with an IP allow list and selectable groups for Home Assistant, Grafana or Homepage. Also available in
  **Prometheus** text format at `/api/stats/metrics`.

### Notifications

- Channels built on the notify library: webhook, raw HTTP request, ntfy, Discord, Slack, Telegram, Microsoft
  Teams, Matrix, Pushover, email (SMTP, SendGrid, Mailgun, Amazon SES), SMS (Twilio, Plivo), PagerDuty and more.
- Each channel has its own events, thresholds, notes, colour and delivery history (kept 30 days by default).
- Events: backend down or up, sign-in server down or up, certificate expiry, new bans, Caddy crashes, failed
  applies, Caddyfile changed outside the app, server-error spikes, maintenance start and end, and SSH tunnel
  drops.

### Caddy process and Build Center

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

### SSH tunnel (no public IP needed)

- CMDdy signs in to a server with a public address over SSH and asks it to forward ports 80/443 (or
  any ports) down the tunnel to Caddy. Nothing needs to be installed on that server.
- **Built-in SSH client** (default, all systems). It passes each visitor's real IP to Caddy with the PROXY
  protocol, so IP rules, GeoIP, bans, rate limits and logs see the real visitor. Alternatively, use the system
  OpenSSH or PuTTY plink.
- **Key or password sign-in.** The host key is remembered on first connect.
- **On/off switch.** The tunnel only connects once Caddy is listening, and pauses if Caddy stops.
- **Server check on connect:** confirms over SSH that each forwarded port listens where it should (using `ss`,
  `netstat`, `/proc/net/tcp` or `lsof`). If not, it shows a warning with fixes.
- **Health checks only through the tunnel:** a round-trip echo through a loopback-only port on the server (37583
  by default) plus a check that Caddy answers. Monitoring shows uptime, round trip, failed checks, traffic and
  drop history.

### Users and sign-in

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

### Usability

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

---

## Supported systems

| System | CPU | Download | Notes |
| --- | --- | --- | --- |
| Windows 10 / 11, Windows Server 2016 or newer | x64 (amd64) | `cmddy-windows.zip` | Tested |
| Windows 11 on ARM | arm64 | build from source | **Experimental**: built by `build.sh`, not run in testing |
| Linux (any modern distribution, systemd or OpenRC) | x86-64, arm64 | `cmddy-linux.tar.gz` | Tested |
| Debian 11+ / Ubuntu 22.04+ / Raspberry Pi OS (64-bit) | amd64, arm64 | `cmddy-debian-amd64.deb`, `cmddy-debian-arm64.deb` | Installed and removed in testing |
| Fedora, RHEL / Rocky / AlmaLinux 9+, openSUSE | x86_64, aarch64 | `cmddy-<version>-1.x86_64.rpm` (built by `build.sh`) | Installed in testing (Fedora) |
| Arch Linux, Manjaro, EndeavourOS | x86_64, aarch64 | `cmddy-<version>-1-x86_64.pkg.tar.zst` (built by `build.sh`) | Installed and removed in testing |
| Alpine Linux 3.17+ (OpenRC) | x86_64, aarch64 | `cmddy_<version>-r1_x86_64.apk` (built by `build.sh`) | Installed and removed in testing |
| Docker / Podman | amd64, arm64 | `Dockerfile`, `packaging/docker/compose.yaml` | Image built and run in testing |
| Flatpak (per-user desktop install) | x86_64, aarch64 | `packaging/flatpak/` (built by `build.sh` with flatpak-builder) | **Experimental**: manifest checked, not built in testing |
| OPNsense 26.7+ (FreeBSD 15) / 26.1 (FreeBSD 14) | amd64 | `cmddy-opnsense-amd64.pkg` / `cmddy-opnsense-fbsd14-amd64.pkg` | **Experimental**: package format checked, not yet run on OPNsense |
| macOS 12 or newer | Apple silicon (arm64) | build from source | **Experimental**: not regularly tested |

CMDdy has no runtime dependencies. The Build Center needs internet access the first time to download
Go, xcaddy and the Caddy source.

---

## Installation

The downloads contain the program, the source code, an example configuration and these documents. They contain
**no data folder**: it is created on the first start.

### Windows

1. **Extract** `cmddy-windows.zip` to a folder you control, for example `C:\CMDdy`. Avoid
   `C:\Program Files`, because CMDdy writes its data folder next to the program.
2. **Run it once from a terminal** so you can see the first-start password. Open PowerShell in that folder and
   run:
   ```powershell
   .\cmddy.exe
   ```
   Windows SmartScreen may warn that the app is unrecognized, because the executable isn't code-signed. Choose
   **More info → Run anyway**.
3. **Note the password** printed in the box (user `admin`). It is shown only once. See [First start](#first-start).
4. **Allow the firewall prompts.** Windows Defender Firewall asks the first time CMDdy (port 8443) and
   Caddy (ports 80/443) listen. Allow at least private networks.
5. **Open** <https://localhost:8443> (or `https://<this-pc>:8443` from another device) and sign in.
6. **Build Caddy:** if no Caddy executable is configured, only the Build Center is shown. Press **Build Caddy**.
   Go and xcaddy are downloaded into `data\build` if needed, and the new Caddy is selected and started. You can
   also point `caddy_bin` in `config.yaml` at an existing `caddy.exe`.

**Run as a Windows service** (starts with Windows, restarted if it stops). From an administrator PowerShell in
the program's folder:

```powershell
.\cmddy.exe --install-service      # uses .\data; add --datadir / --config / --listen to change them
.\cmddy.exe --uninstall-service    # stops and removes the service; the data folder is kept
```

If there is no `config.yaml` yet, `--install-service` creates one and prints the admin password in the
terminal, because a service has no window. The service is named `cmddy` (shown as "CMDdy" in Services), runs as
LocalSystem and writes its log to `data\cmddy.log`. Stop or start it with `sc stop cmddy` / `sc start cmddy`.

**SSH tunnel on Windows:** the built-in client needs nothing extra. To use PuTTY instead, put `plink.exe` in the
data folder (or set `plink_bin`). The Windows OpenSSH client also works.

### Linux

1. **Extract** the archive and pick the binary for your CPU: `cmddy-linux-amd64` (most PCs and servers)
   or `cmddy-linux-arm64` (Raspberry Pi 4/5 with a 64-bit OS, ARM servers).
   ```sh
   tar -xzf cmddy-linux.tar.gz
   cd cmddy
   chmod +x cmddy-linux-amd64
   ```
2. **Try it out:**
   ```sh
   ./cmddy-linux-amd64 --datadir ./data
   ```
   Note the admin password printed on the first start, then open `https://<server>:8443`.
3. **Ports 80 and 443** need permission on Linux. Either use the systemd unit below (recommended), run as root, or
   grant the capability to each Caddy build:
   ```sh
   sudo setcap cap_net_bind_service=+ep data/bin/caddy_*
   ```
4. **Firewall:** open the ports you use, for example `sudo ufw allow 80,443/tcp`. Open 8443 only to your LAN or
   VPN (see [Security recommendations](#security-recommendations)).

**Install a package (recommended).** Every package installs the same layout, creates the `cmddy` service
account, writes `/etc/cmddy/config.yaml` with a random admin password (printed once during the install), gives
the account the data folder `/var/lib/cmddy` (mode 700), and installs a service that lets Caddy bind ports 80
and 443 without root.

| Distribution | Install | Service |
| --- | --- | --- |
| Debian, Ubuntu, Raspberry Pi OS | `sudo apt install ./cmddy-debian-amd64.deb` (or `-arm64`) | systemd, enabled and started |
| Fedora, RHEL, Rocky, AlmaLinux | `sudo dnf install --nogpgcheck ./cmddy-<version>-1.x86_64.rpm` | systemd, enabled and started |
| openSUSE | `sudo zypper install --allow-unsigned-rpm ./cmddy-<version>-1.x86_64.rpm` | systemd, enabled and started |
| Arch Linux and derivatives | `sudo pacman -U ./cmddy-<version>-1-x86_64.pkg.tar.zst` | systemd; start it with `sudo systemctl enable --now cmddy` (Arch packages never start services themselves) |
| Alpine | `sudo apk add --allow-untrusted ./cmddy_<version>-r1_x86_64.apk` | OpenRC (`/etc/init.d/cmddy`), added to the default runlevel and started |

The packages are not signed, hence `--nogpgcheck`, `--allow-unsigned-rpm` and `--allow-untrusted`.

Where the files go:

| | Debian / Ubuntu | RPM, Arch | Alpine | OPNsense |
| --- | --- | --- | --- | --- |
| Program | `/bin/cmddy` | `/usr/bin/cmddy` | `/usr/bin/cmddy` | `/usr/local/bin/cmddy` |
| Config | `/etc/cmddy/config.yaml` (root:cmddy 640) | same | same | `/usr/local/etc/cmddy/config.yaml` |
| Data | `/var/lib/cmddy` (cmddy 700) | same | same | `/var/db/cmddy` |
| Service | `/lib/systemd/system/cmddy.service` | `/usr/lib/systemd/system/cmddy.service`, account from `/usr/lib/sysusers.d/cmddy.conf` | `/etc/init.d/cmddy`, settings in `/etc/conf.d/cmddy` | `/usr/local/etc/rc.d/cmddy` |
| Logs | `journalctl -u cmddy` | `journalctl -u cmddy` | `/var/log/cmddy/cmddy.log` (rotated by logrotate) | `/var/log/cmddy/cmddy.log` |
| Docs and licenses | `/usr/share/doc/cmddy` | `/usr/share/doc/cmddy`, `/usr/share/licenses/cmddy` | same as RPM | `/usr/local/share/doc/cmddy` |

How ports 80 and 443 are allowed: the systemd units set `AmbientCapabilities=CAP_NET_BIND_SERVICE` and the
OpenRC script sets `capabilities="^cap_net_bind_service"`. The capability is inherited by Caddy, which CMDdy
starts, so every Caddy build (including those from the Build Center) can bind the ports while running as
`cmddy`. If data was copied into the data folder by hand, the install hands it to the `cmddy` account.

Removing the package (`apt remove`, `dnf remove`, `pacman -R`, `apk del`) stops the service and keeps the config,
the data and the account, so hosts and certificates are never lost. Delete `/etc/cmddy` and `/var/lib/cmddy` by
hand if you no longer need them. See `/usr/share/doc/cmddy/README-linux.md`.

**Any other distribution: install as a service with one command:**

```sh
sudo cp cmddy-linux-amd64 /usr/local/bin/cmddy
sudo cmddy --install-service --datadir /var/lib/cmddy --config /etc/cmddy/config.yaml
sudo cmddy --uninstall-service      # later, to remove it (the data folder is kept)
```

`--install-service` creates the `cmddy` account (change it with `--service-user`), gives it the data folder,
writes `/etc/systemd/system/cmddy.service` (or `/etc/init.d/cmddy` on OpenRC systems), and enables and starts
it. If there is no `config.yaml` yet it creates one and prints the admin password. `cmddy.service` in the
archive is the same systemd unit for installing by hand.

If your distribution's own `caddy` service is running, stop and disable it first
(`sudo systemctl disable --now caddy`), because CMDdy runs Caddy itself.

**SSH tunnel on Linux:** the built-in client needs nothing extra. For the system client, install OpenSSH
(`openssh-client`).

### Docker

The image contains CMDdy and a stock Caddy (from the official `caddy:2-alpine` image) and runs as the
unprivileged `cmddy` account (uid 1000). Everything is stored in the `/data` volume.

Released images are published to GitHub Packages for amd64 and arm64:

```sh
docker pull ghcr.io/cerothen/cmddy:beta        # newest pre-release; :latest is the newest release
```

To build it yourself:

```sh
docker build -t cmddy .                                          # or: VERSION=… ./build.sh
docker compose -f packaging/docker/compose.yaml up -d --build    # the example compose file
docker compose -f packaging/docker/compose.yaml logs cmddy       # shows the first admin password
```

Example `compose.yaml` (also in `packaging/docker/compose.yaml`):

```yaml
services:
  cmddy:
    image: cmddy:latest
    build: .
    restart: unless-stopped
    ports:
      - "8443:8443"      # web UI (keep it on your LAN or behind a VPN)
      - "80:80"          # sites served by Caddy
      - "443:443"
      - "443:443/udp"    # HTTP/3
    sysctls:
      - net.ipv4.ip_unprivileged_port_start=0   # lets the unprivileged account bind 80/443
    environment:
      TZ: America/Toronto
      # CMDDY_ADMIN_PASSWORD: change-me        # otherwise a random password is printed in the log
    volumes:
      - cmddy-data:/data
volumes:
  cmddy-data:
```

| Environment variable | Meaning |
| --- | --- |
| `CMDDY_ADMIN_PASSWORD` | Admin password for a new `/data/config.yaml` (default: random, printed once in the log). |
| `CMDDY_HTTP_PORT`, `CMDDY_HTTPS_PORT` | Caddy's default ports for a new config (default 80 and 443). |
| `TZ` | Time zone for logs and schedules. |

The entrypoint starts as root only to give `/data` to the `cmddy` account, then drops to it. To bundle a Caddy
with plugins, build with `--build-arg CADDY_IMAGE=<your caddy image>`, or build one in the Build Center (it is
saved in `/data`). Add `network_mode: host` instead of `ports:` if Caddy must see the real client addresses of
other containers or reach services on the host. A health check calls the web interface every 30 seconds.

### Flatpak

> **Experimental.** The manifest has been checked but the bundle has not been built and run in testing.

For running CMDdy as yourself on a desktop. `build.sh` builds `cmddy-<version>-x86_64.flatpak` when
`flatpak-builder` and the `org.freedesktop.Platform//24.08` runtime are installed:

```sh
flatpak install --user ./cmddy-<version>-x86_64.flatpak
flatpak run io.github.cerothen.CMDdy --open     # starts CMDdy and opens the web UI (also the menu entry)
flatpak run io.github.cerothen.CMDdy            # runs it in the terminal
```

The data and config are in `~/.var/app/io.github.cerothen.CMDdy/data/cmddy`, and the first admin password
is saved there in `first-start.txt`. A sandboxed user can't bind ports below 1024, so Caddy serves hosts on
**10080 (HTTP) and 10443 (HTTPS)**; forward 80 and 443 to them on your router.

### macOS (experimental)

No macOS binary is included in the downloads. Build one with Go (see [Building from source](#building-from-source)):

```sh
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o cmddy .
xattr -d com.apple.quarantine cmddy 2>/dev/null || true
./cmddy --datadir ./data
```

Allow incoming connections when macOS asks. To start it automatically, run
`sudo ./cmddy --install-service --datadir "$PWD/data"` (a LaunchDaemon that starts at boot and runs as the data
folder's owner), or without `sudo` for a LaunchAgent that runs while you are signed in. Remove it with
`--uninstall-service`. Or create a LaunchAgent by hand at `~/Library/LaunchAgents/local.cmddy.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>local.cmddy</string>
  <key>ProgramArguments</key><array>
    <string>/Users/YOU/cmddy/cmddy</string>
    <string>--datadir</string><string>/Users/YOU/cmddy/data</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Users/YOU/cmddy/cmddy.log</string>
  <key>StandardErrorPath</key><string>/Users/YOU/cmddy/cmddy.log</string>
</dict></plist>
```

Then run `launchctl load ~/Library/LaunchAgents/local.cmddy.plist`. The first-start password is written
to the log file.

### OPNsense

> **Experimental.** The package format has been checked but it has not yet been run on OPNsense.

```sh
pkg add ./cmddy-opnsense-amd64.pkg
```

On OPNsense 26.1 (FreeBSD 14) use `cmddy-opnsense-fbsd14-amd64.pkg` instead; `pkg` refuses a package built for another FreeBSD version.

Run it as root on the firewall (console option 8 or SSH). Because OPNsense itself uses ports 80 and 443, the package
sets Caddy's ports to **10080 (HTTP) and 10443 (HTTPS)** in `/usr/local/etc/cmddy/config.yaml`; change them later in
Settings → Caddy. It creates the `cmddy` account, the data folder `/var/db/cmddy` and the log
`/var/log/cmddy/cmddy.log` (or `/var/db/cmddy/log/cmddy.log` when `/var/log` is full), starts the service and starts it at boot. It also adds `configctl cmddy
start|stop|restart|status`, a Monit check that restarts CMDdy if it stops (turn on **Services → Monit**), and
a **Services → CMDdy (Caddy)** page in the OPNsense menu with the service status, Start/Stop/Restart buttons and
an **Open CMDdy** button. CMDdy is also listed with the other services on the Lobby dashboard and under System →
Diagnostics → Services. The web interface is on port 10440: allow it from your LAN only. To serve sites to the internet, add NAT port forwards from
WAN 80/443 to 127.0.0.1 10080/10443 after moving the OPNsense GUI off 443. `pkg delete cmddy` keeps the config and
data. Details: `/usr/local/share/doc/cmddy/README-opnsense.md`.

On plain FreeBSD, `cmddy --install-service` writes an rc.d script that does the same.

### Building from source

You need [Go](https://go.dev/dl/) 1.24 or newer. The module asks for a newer toolchain, which Go downloads
automatically with the default `GOTOOLCHAIN=auto`. No C compiler is needed.

```sh
./build.sh                 # executables, .deb, .rpm, Arch, Alpine and OPNsense packages, Docker image, Flatpak
VERSION=2026.11.30 ./build.sh
DOCKER=0 FLATPAK=0 ./build.sh                          # skip the Docker image and the Flatpak
DOCKER_PLATFORMS=linux/amd64,linux/arm64 ./build.sh   # multi-arch image with docker buildx
# or only this machine:
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o cmddy .
```

On Windows (PowerShell):

```powershell
$env:CGO_ENABLED = "0"; go build -trimpath -ldflags "-s -w" -o cmddy.exe .
```

The packages are written by Go programs, so no `dpkg-deb`, `rpmbuild`, `makepkg`, `abuild` or FreeBSD machine
is needed: `packaging/mkpkg` makes the Debian and OPNsense packages, and `packaging/linuxpkg` makes the RPM,
Arch and Alpine packages from `packaging/linux/nfpm.yaml` with [nfpm](https://nfpm.goreleaser.com) (its own Go
module, so it isn't part of CMDdy's dependencies). The Docker image needs Docker, and the Flatpak needs
`flatpak-builder`; `build.sh` skips them when those are not installed.

To regenerate the third-party notices after changing dependencies, run
`./packaging/gen-third-party.sh > THIRD_PARTY_LICENSES.md`. To change the translations, edit
`frontend/i18n/translations.psv` and run `go run ./frontend/i18n`.

---

## First start

When CMDdy starts without `--config` and finds no `config.yaml` in any of the
[usual places](#configyaml), it:

1. creates the data folder (`data` next to the program, or the one given with `--datadir`);
2. writes `data/config.yaml` with the user `admin` and a new random password, storing **only its bcrypt hash**;
3. prints the password **once** in the terminal (or service log):

```text
================================================================
 First start: created /opt/cmddy/data/config.yaml
 Sign in with  user: admin   password: xxxxxxxxxxxxxxxxxxxx
 This password is shown only now; only its hash is saved.
 Change it later with --hash-password and edit config.yaml.
================================================================
```

The setup guide opens after you sign in. It helps you choose how sites are reached (local only, directly, or
through the SSH tunnel), set up certificates, check DNS and add your first host.

**Changing the admin password or recovering access:**

```sh
cmddy --hash-password 'new-password'
```

Paste the printed hash into `password_hash` in `config.yaml` and restart CMDdy. You can also delete
`config.yaml` (keep a copy if you changed other settings) and restart to get a new random password. Other users
are managed on the Users page.

---

## Using CMDdy

The sidebar groups everything by what it is about. Each page has a few tabs, and the host and route editors use
the same categories, so a setting is in the same place globally and per host.

| Page | Tabs | What you do there |
| --- | --- | --- |
| **Dashboard** | | Caddy status (start, stop, apply), live traffic, backend health, certificates, bans, performance |
| **Sites & Routes** | | Add, edit, reorder, enable or disable hosts, bulk actions, per-host statistics, import from a Caddyfile or Nginx Proxy Manager |
| **Templates** | | Built-in and your own host and route templates; export and import them |
| **Access Control** | Forward auth, Basic auth, IP access lists, caddy-security, Rate limits | Sign-in providers, user groups, reusable allow/deny lists, rate limit zones |
| **Threat Blocking** | Overview, fail2ban, CrowdSec, Web firewall, GeoIP | Test why a request is blocked, bans and ban rules, CrowdSec decisions and connection, firewall defaults, country database |
| **Certificates & TLS** | Certificates, ACME & DNS-01, Wildcards, Storage, Local CA | Certificates in use, ACME email and CA, Let's Encrypt lifetime, DNS provider, wildcard certificates, the local CA |
| **Monitoring & Alerts** | Health checks, Notifications, Statistics, Request history, Statistics API, Status page | Backend checks and down pages, alert channels and events, history retention, the JSON/Prometheus API, the public status page |
| **Server Settings** | Caddy, SSH tunnel, Error pages | Caddy process, ports and HTTPS upgrade, the tunnel, the unknown-host page and custom 401/403/404/429 pages |
| **CMDdy Settings** | Updates, Web UI, Single sign-on, History & backup | CMDdy updates, the web interface certificate, SSO, configuration history and full backups |
| **Build Center** | | Build Caddy with plugins, switch between builds |
| **Users** | | Users, groups, roles and per-area permissions (admins) |
| **Requests**, **Logs** | | Request history; the audit trail, live Caddy logs and tunnel logs |
| **Help** | | The built-in documentation viewer (the files in [docs](docs/index.md)) |
| **My account** (lock icon) | Sign-in security, API tokens, API reference | Two-factor sign-in, passkeys, language, personal API tokens and the REST API reference |

The host editor has the tabs **General, Routes, Certificates & TLS** (HTTP hosts),
**Access Control, Threat Blocking, Monitoring, Notes & Tags** and **Advanced (Code)**. Every option sits in a
titled section. **General** has the sections General (name, enabled, type, hostnames, or the match protocol for
layer-4 hosts), Listeners, Load balancer (policy and the upstreams table) and the options of the host type. The route editor has
**General, Access Control, Threat Blocking, Notes** and **Advanced (Code)**; a route inherits its host's access
control and threat blocking unless you give it its own.

**A typical first site:**

1. **Sites & Routes → + Add Host** (or **⋯ → New host from a template** for a ready-made one). Enter the hostname, for
   example `app.example.com`, and the backend address, for example `http://192.168.1.20:8080`.
2. **Certificates & TLS → ACME & DNS-01:** set an ACME email so Caddy gets public certificates (ports 80 and 443
   must reach this machine, or set a DNS provider for DNS-01).
3. Optional: on the host's **Access Control** tab add LAN only, an IP list or a sign-in provider; on its
   **Threat Blocking** tab turn on fail2ban, CrowdSec, a country filter or the web firewall; on its
   **Monitoring** tab set a health check.
4. **Save**, then **Apply**. CMDdy shows the Caddyfile changes, checks them with Caddy, and reloads Caddy. If
   Caddy rejects them, the previous configuration stays active.

**Automating with the API:** create a token on **My account → API tokens** and send it as
`Authorization: Bearer cmddy_pat_…`. For example, list hosts and apply the configuration:

```sh
curl -H "Authorization: Bearer $TOKEN" https://cmddy.lan:8443/api/hosts
curl -X POST -H "Authorization: Bearer $TOKEN" https://cmddy.lan:8443/api/caddy/reload
```

The OpenAPI 3.1 description is at `https://<host>:8443/api/openapi.json` (import it into Postman, Insomnia or a
code generator).

---

## Upgrading

1. Download a full backup first: **Settings → History & backup → Full backup**. (Packages: `apt`, `dnf`,
   `pacman` and `apk` upgrades keep the config and data and restart the service.)
2. Stop CMDdy, replace the executable (keep the `data` folder), and start it again.
3. The database upgrades itself on start. Changes only add columns and never remove data.
4. Read `CHANGELOG.md`. Some updates ask for one **Apply** to bring the running Caddy configuration up to date.

---

## Configuration

### Command-line options

Options can be written with one or two dashes (`-datadir` or `--datadir`), and values with a space or `=`.

| Option | Meaning |
| --- | --- |
| `--config <path>` | Use this config file. No first-start file is created. |
| `--datadir <path>` | Data folder (default: `data` next to the executable). |
| `--listen <addr>` | Web interface address, overrides `listen_addr` (for example `127.0.0.1:8443` or `:9443`). |
| `--init-config <path>` | Write a new `config.yaml` with a random admin password (printed once), then exit. Used by the packages. |
| `--http-port <port>` | With `--init-config`: the default HTTP port Caddy serves hosts on (default 80). |
| `--https-port <port>` | With `--init-config`: the default HTTPS port Caddy serves hosts on (default 443). |
| `--hash-password <pw>` | Print a bcrypt hash for `password_hash` in `config.yaml`, then exit. |
| `--install-service` | Install and start CMDdy as a service (Windows service, systemd, OpenRC, launchd or FreeBSD rc.d) with the given `--datadir`, `--config` and `--listen`, then exit. Needs administrator / root rights. |
| `--uninstall-service` | Stop and remove that service, then exit. The data folder is kept. |
| `--service-user <name>` | With `--install-service` on Linux and FreeBSD: the account the service runs as (default `cmddy`, created if missing). |
| `--version` | Print the version and exit. |
| `-h`, `--help` | List the options and exit. |

Examples:

```sh
cmddy --datadir /srv/cmddy --listen 127.0.0.1:8443        # run in the foreground
cmddy --init-config /etc/cmddy/config.yaml --http-port 8080 --https-port 8443
cmddy --hash-password 'new-password'                        # then paste the hash into config.yaml
sudo cmddy --install-service --datadir /var/lib/cmddy --service-user caddyadmin
```

### config.yaml

Lookup order: `--config`, then `<datadir>/config.yaml`, then `config.yaml` next to the executable, then
`/etc/cmddy/config.yaml` or `/usr/local/etc/cmddy/config.yaml` (Linux, macOS, FreeBSD) or
`%ProgramData%\cmddy\config.yaml` (Windows).

| Key | Default | Meaning |
| --- | --- | --- |
| `username` / `password_hash` | `admin` / generated | The superuser account (bcrypt hash). |
| `listen_addr` | `:8443` | Address of the web interface. |
| `ui_tls` | `auto` | `auto`: the web interface uses HTTPS with a certificate from CMDdy's local CA (`data/ui-tls`). `off`: plain HTTP. |
| `tls_cert_file` / `tls_key_file` | empty | Use this PEM certificate and key for the web interface instead of the local CA (reloaded when changed). |
| `http_port` / `https_port` | `80` / `443` | Caddy's default main ports. Settings → Caddy → Listening ports overrides them. |
| `caddy_bin` | `caddy` | Caddy executable. If it doesn't exist and no build is selected, only the Build Center is shown. |
| `caddy_admin_api` | `unix/<datadir>/caddy/admin.sock` (`http://localhost:2019` where the system has no Unix sockets, e.g. Windows before 10 1803) | Caddy's admin API. It is a Unix socket only CMDdy's user can open, so other local users and processes can't reconfigure Caddy. Set an address to use TCP instead. |
| `db_path` | `<datadir>/cmddy.db` | Main SQLite database. A database from an earlier build is renamed to this on the first start. |
| `requests_db_path` | `<datadir>/requests.db` | Request history database. |
| `go_bin`, `xcaddy_bin` | `go`, `xcaddy` | Build tools (searched, or downloaded if missing). |
| `ssh_bin`, `plink_bin` | empty (search) | System SSH clients for the tunnel. |

Everything else is set in the web interface and stored in the database. `config.yaml.example` is an annotated
copy.

### The data folder

| Path | Contents |
| --- | --- |
| `config.yaml` | Created on first start (mode 600). |
| `cmddy.db`, `requests.db` | Settings, users, statistics; request history. |
| `Caddyfile` | Bootstrap only (opens Caddy's admin API). The real configuration is kept encrypted in the database and loaded through the admin API, so its secrets are never on disk. |
| `caddy/` | Caddy's working folder, config and certificate storage. |
| `bin/`, `build/` | Caddy builds; Go, xcaddy and build caches. |
| `history/` | Saved configurations (last 30 applies). |
| `cert-backups/` | Certificates moved aside by Re-issue. |
| `geoip/` | Downloaded country databases. |
| `fail2ban/`, `security/`, `*.basicauth` | Ban files, caddy-security data, basic auth files. |
| `health/`, `maintenance/`, `status/` | Down pages, maintenance pages, public status page. |
| `tunnel/` | SSH key (if pasted), known hosts. Readable only by CMDdy. |
| `ui-tls/` | The web interface's local CA and certificate (`ca.crt` is the one to trust). |

Back this folder up. It contains private keys, password hashes and API secrets.

### Network ports

| Port | Where | Purpose |
| --- | --- | --- |
| 8443/tcp | this machine | CMDdy web interface (HTTPS; plain HTTP is redirected) |
| 80, 443/tcp (+443/udp for HTTP/3) | this machine | Caddy, serving your sites (Settings → Caddy → Listening ports; 10080/10443 on OPNsense) |
| 2019/tcp | localhost only | Caddy admin API, never forwarded (a Unix socket instead of a port wherever the system supports it) |
| 37583/tcp | SSH server, loopback only | Tunnel health check (configurable) |

---

## Security recommendations

- **Don't expose port 8443 to the internet.** The web interface uses HTTPS (trust the local CA from
  Settings → Web UI, or set your own certificate). Reach it over your LAN or a VPN,
  or publish it through Caddy itself as a host with HTTPS and an access rule (LAN only, an IP list, or a sign-in
  provider). Then bind it to localhost with `--listen 127.0.0.1:8443`.
- **Turn on two-factor sign-in** for every admin, and give other people their own accounts with the least access
  they need.
- **Keep backups private.** Full backups and the data folder contain certificate private keys, password hashes,
  API tokens and SSH keys.
- **Back up `secret.key` with the database.** DNS credentials and other stored secrets are encrypted with it;
  without it they must be entered again. Full backups include it.
- **Keep Caddy current.** Rebuild in the Build Center from time to time to pick up Caddy and plugin security
  fixes.
- **Prefer SSH keys** over passwords for the tunnel, and use a dedicated account on the server.
- **Check dependencies for known vulnerabilities** when building from source: `go install
  golang.org/x/vuln/cmd/govulncheck@latest && govulncheck ./...`.
- The Go toolchain that the Build Center downloads is checked against the Go checksum database
  (sum.golang.org) before it is used. Set `GOSUMDB=off` only if that server is unreachable and you trust your
  `GOPROXY`.

---

## SSH tunnel: remote server setup

On the server with the public address, in `/etc/ssh/sshd_config`:

```text
AllowTcpForwarding yes          # or "remote"; "yes" also enables the health check
GatewayPorts clientspecified    # so forwards bound to 0.0.0.0 listen on the public address
```

Restart sshd (`sudo systemctl restart ssh` on Debian/Ubuntu, `sudo systemctl restart sshd` elsewhere), open the
forwarded ports in the server's firewall and any cloud security group, and point your DNS records at the server.
Ports below 1024 need a root login on the server, or forward a higher port and redirect it with the firewall.
When the tunnel connects, the server check tells you if anything is still missing.

---

## Troubleshooting

- **Forgot the admin password:** see [First start](#first-start).
- **Only the Build Center is visible:** no Caddy executable was found. Build one, or set `caddy_bin`.
- **Apply fails:** the review shows Caddy's own error, and the previous configuration stays active.
- **A feature is greyed out:** the running Caddy lacks the plugin named on its badge. Add it in the Build Center.
- **Certificates aren't issued:** set an ACME email (Certificates & TLS → ACME & DNS-01), make sure ports 80/443 reach this machine (or use
  DNS-01), and check the Logs page. Until ACME is set up, Caddy uses its local CA on purpose.
- **SSH tunnel warning "only listens on the server's loopback":** set `GatewayPorts clientspecified` on the
  server, restart sshd, and choose Reconnect now.
- **"Not all configured features are running" on the dashboard:** the running Caddy lacks plugins your
  settings use. Press **Build Caddy with these plugins**, or keep running without those features.
- **The browser warns about the web interface certificate:** download the CA from Settings → Web UI (or
  `https://<host>:8443/ui-ca.crt`) and trust it, or set `tls_cert_file` / `tls_key_file`.
- **Passkeys can't be added:** passkeys need the web interface opened by a hostname over HTTPS (not an IP
  address).
- **Packages: the service doesn't start:** `systemctl status cmddy` and `journalctl -u cmddy -b` (Alpine:
  `rc-service cmddy status` and `/var/log/cmddy/cmddy.log`). Check that `/var/lib/cmddy` belongs to `cmddy`.
- **Logs:** the Logs page in the app, the terminal, or `journalctl -u cmddy` on Linux.

---

## Third-party software and services

### Included in the CMDdy executables

The executables are compiled with Go and statically include the Go standard library and these modules. All of
them are under permissive licenses that allow redistribution, and their full license texts and notices are in
**[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)**, which ships with every download.

| Component | License | Used for |
| --- | --- | --- |
| Go standard library and runtime (The Go Authors) | BSD-3-Clause | Everything |
| golang.org/x/crypto, golang.org/x/sys (The Go Authors) | BSD-3-Clause | bcrypt, SSH client, system calls |
| golang.org/x/mod (The Go Authors) | BSD-3-Clause | Checking the Go toolchain download against sum.golang.org |
| modernc.org/sqlite (SQLite translated to Go) | BSD-3-Clause; SQLite itself is public domain | Databases |
| modernc.org/libc, mathutil, memory | BSD-3-Clause (libc includes musl libc code, MIT) | SQLite runtime |
| go.yaml.in/yaml/v3 (The YAML Project, Canonical Ltd. and others) | MIT and Apache-2.0 (NOTICE included) | config.yaml |
| github.com/coder/websocket (Coder) | ISC | Live dashboard updates (WebSocket) |
| github.com/oschwald/maxminddb-golang (Gregory J. Oschwald) | ISC | Reading GeoIP databases |
| github.com/pquerna/otp (Paul Querna) | Apache-2.0 (NOTICE included) | Two-factor codes (TOTP) |
| github.com/boombuler/barcode (Florian Sundermann) | MIT | Two-factor QR codes |
| github.com/go-webauthn/webauthn, go-webauthn/x | BSD-3-Clause | Passkeys |
| github.com/fxamacker/cbor/v2, github.com/x448/float16 | MIT | Passkeys (CBOR) |
| github.com/google/go-tpm | Apache-2.0 | Passkeys (TPM attestation) |
| github.com/golang-jwt/jwt/v5 | MIT | Passkeys metadata |
| github.com/go-viper/mapstructure/v2 | MIT | Passkeys dependency |
| github.com/crewjam/saml | BSD-2-Clause | SAML single sign-on |
| github.com/russellhaering/goxmldsig | Apache-2.0 | SAML signatures |
| github.com/beevik/etree | BSD-2-Clause | SAML XML |
| github.com/jonboulle/clockwork | Apache-2.0 | SAML dependency |
| github.com/dustin/go-humanize (Dustin Sallings) | MIT | SQLite dependency |
| github.com/google/uuid (Google Inc.) | BSD-3-Clause | SQLite dependency |
| github.com/remyoudompheng/bigfft (The Go Authors) | BSD-3-Clause | SQLite dependency |
| github.com/mattn/go-isatty (Yasuhiro Matsumoto) | MIT | SQLite dependency (Windows, macOS) |
| github.com/ncruces/go-strftime (Nuno Cruces) | MIT | SQLite dependency (Windows, macOS) |

The web interface (HTML, CSS and JavaScript) is CMDdy's own code and loads nothing from other sites.

### Downloaded or built on your machine (not included in the download)

When you use these features, CMDdy downloads or builds third-party software on your machine. Each one is
under its own license, which you accept by using it. If you **redistribute** a Caddy executable built by the Build
Center, you must follow the licenses of Caddy and every plugin in it.

| Software | Source | License |
| --- | --- | --- |
| [Caddy](https://github.com/caddyserver/caddy) | built from source with xcaddy | Apache-2.0 |
| [xcaddy](https://github.com/caddyserver/xcaddy) | Go module proxy | Apache-2.0 |
| [Go toolchain](https://go.dev) | proxy.golang.org | BSD-3-Clause |
| Caddy plugins you select: [caddy-l4](https://github.com/mholt/caddy-l4), [caddy-maxmind-geolocation](https://github.com/porech/caddy-maxmind-geolocation), [caddy-fail2ban](https://github.com/Javex/caddy-fail2ban), [caddy-crowdsec-bouncer](https://github.com/hslatman/caddy-crowdsec-bouncer), [caddy-security](https://github.com/greenpau/caddy-security), [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit), [caddy-remote-host](https://github.com/muety/caddy-remote-host), [coraza-caddy](https://github.com/corazawaf/coraza-caddy) with the [OWASP Core Rule Set](https://coreruleset.org), [caddy-dns providers](https://github.com/caddy-dns) | Go module proxy | See each project's LICENSE file |

### Data and services

- **DB-IP Lite** country database: *IP Geolocation by [DB-IP](https://db-ip.com)*, licensed under
  [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/). The attribution is shown in
  Threat Blocking → GeoIP. Keep it if you show or publish data derived from it.
- **MaxMind GeoLite2:** *This product can use GeoLite2 data created by MaxMind, available from
  [https://www.maxmind.com](https://www.maxmind.com).* GeoLite2 is downloaded with your own MaxMind account and
  is subject to the [GeoLite2 End User License Agreement](https://www.maxmind.com/en/geolite2/eula), including
  its attribution and update requirements.
- **ACME certificate authorities** (Let's Encrypt, ZeroSSL): when you set an ACME email, Caddy requests
  certificates on your behalf and accepts the CA's terms, such as the
  [Let's Encrypt Subscriber Agreement](https://letsencrypt.org/repository/). You are responsible for following
  them, including rate limits.
- **CrowdSec, fail2ban, Nginx Proxy Manager, OpenSSH, PuTTY, ntfy, Discord, DNS providers and the apps named in
  presets** are separate products. CMDdy only talks to them, reads their files, or writes
  configuration for them. None of them is included or endorsed.

---

## Disclaimers

- **No warranty.** CMDdy is provided "as is", without warranty of any kind, express or implied,
  including merchantability, fitness for a particular purpose and non-infringement. In no event are the authors
  liable for any claim, damages or other liability arising from the software or its use. This includes downtime,
  data loss, security incidents, certificate problems or blocked visitors.
- **You run it at your own risk.** CMDdy changes how your web server answers the internet. Review
  configurations before applying them, keep backups, and test access rules. Bans, GeoIP filters and rate limits
  can lock out legitimate visitors, including you.
- **Security features reduce risk; they don't remove it.** Threat blocking, sign-in providers, IP lists and GeoIP
  rely on third-party data and software that can be wrong, incomplete or bypassed.
- **GeoIP data is approximate.** Country lookups can be wrong, and VPNs and proxies hide a visitor's location. LAN
  and private addresses always pass country filters.
- **Privacy.** Request history, logs, statistics and ban lists store visitors' IP addresses, approximate
  countries, paths and signed-in user names. Depending on where you and your visitors are, laws such as the GDPR
  or PIPEDA may apply. Set retention periods (Monitoring & Alerts → Request history and Statistics) that match your
  obligations, and tell your users if required.
- **Third-party terms.** You are responsible for complying with the licenses and terms of the software, data and
  services listed above.
- **Not affiliated.** CMDdy is not affiliated with, endorsed by or sponsored by the Caddy project, Stack
  Holdings GmbH, ZeroSSL, the Internet Security Research Group (Let's Encrypt), MaxMind, DB-IP, CrowdSec, the
  fail2ban project, Nginx Proxy Manager, or any product named in presets.

---

## Trademarks

Caddy® is a registered trademark of Stack Holdings GmbH. Let's Encrypt® is a trademark of the Internet Security
Research Group. MaxMind® and GeoLite2® are trademarks of MaxMind, Inc. Windows® is a trademark of Microsoft
Corporation. macOS® is a trademark of Apple Inc. Linux® is the registered trademark of Linus Torvalds. Raspberry
Pi® is a trademark of Raspberry Pi Ltd. All other product names, logos and brands are the property of their
respective owners. Their use here is for identification only and doesn't imply endorsement.

---

## License

Copyright 2026 Cerothen.

CMDdy is licensed under the [Apache License, Version 2.0](LICENSE). You may use, modify and distribute
it under those terms. When you redistribute it, include `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES.md`.
Unless required by applicable law or agreed to in writing, software distributed under the License is distributed
on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for
the specific language governing permissions and limitations under the License.

Third-party components remain under their own licenses, listed in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
