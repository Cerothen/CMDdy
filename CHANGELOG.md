# Changelog

All notable changes to CMDdy are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
date-based versions (vYYYY.MM.DD.HHmm, UTC; releases up to 0.1.0-beta.5 used [Semantic Versioning](https://semver.org/)).

## [Unreleased]

## [2026.12.31.0156] - 2026-12-31

### New

- **Tunnels:** CMDdy checks over SSH whether the server's own firewall (iptables, nftables, ufw or firewalld) blocks a forwarded port or the WireGuard port of the SSH Controlled type, and shows the command that allows it under **Tunnel stats**. A failed WireGuard connection now says whether that firewall is the cause. Needs a Linux server and an SSH user that is root or can use `sudo` without a password.
- **CMDdy Agent:** on Linux, `--install` warns when the server's firewall blocks the agent's port.
- **IP access lists:** a **Downloaded list (URL)** rule has a menu of ten suggested blocklists (FireHOL, Spamhaus DROP, blocklist.de, NetAPI and others) that fills in the address and refresh interval.

### Improved

- **IP access lists** with list files or downloaded lists are now shared by the hosts using them (a Caddy named route) instead of being copied into each one, so big lists take far less memory. Caddy builds without named routes get a snippet.
- **Access Control:** every tab has a **Help** link.
- **IP access lists:** saving a rule that denies a downloaded list without an **Allow LAN** rule above it now offers to add one, so a public list that contains private ranges can't lock out your own network.

### Fixed

- **OPNsense:** when Web Ports gives ports 80 and 443 to Caddy, tunnel ports that led to 10080 and 10443 now follow, and move back when it is turned off. Before, the tunnel kept "waiting for Caddy" on the old ports. Tunnels already in that state are corrected at the next start.
- Turning a tunnel on no longer drops changes to **Ports to Forward** that were not saved yet: it saves them. Turning it off keeps them in the form.

## [2026.12.30.0237] - 2026-12-30

### Fixed

- WireGuard (SSH Controlled) tunnels listen only on the configured WireGuard UDP Port. They no longer try the SSH port number first. Allow that UDP port in the remote server's firewall; ports below 1024 usually need the SSH user to be root.

## [2026.12.29.0039] - 2026-12-29

Full release of everything since 2026.12.28.0201, listed under the 2026.12.28.1711 pre-release below, plus:

### Improved

- Updated libraries, including those for SQLite, OpenID Connect and SAML sign-in, WebSockets, Matrix notifications and cryptography, and the dashboard grid (GridStack.js 14.1.2).

## [2026.12.28.1711] - 2026-12-28

### Breaking

- **Log files moved and changed format.** Files on disk are now in `logs/caddy/` and `logs/cmddy/` in the data folder:
  - `logs/caddy.log` is split into `logs/caddy/caddy.log` (messages) and `logs/caddy/access.log` (requests).
  - `tunnel/tunnel.log` is now `logs/cmddy/tunnel.log`.
  - The Windows service's `cmddy.log` is now `logs/cmddy/cmddy.log`.
  - Lines no longer start with a time and `stderr` or `stdout`: JSON files hold plain JSON, Standard files a new text layout.
  - Files that were on stay on, as Standard. The old files are not deleted. Update any tool that reads them.
  - API: `caddy_log_file` is replaced by `caddy_app_log`, `caddy_access_log` and `cmddy_log`, and the tunnel's `log_to_file` by `log_format` (`off`, `standard` or `json`).

### New

- **Log files:** Caddy's messages, its access log, CMDdy's own log and the tunnel log can each be written to disk as **Standard** (text) or **JSON**, or be **Off** (Settings › Caddy › Logging, and the tunnel settings).
- **CrowdSec can read the access log:** as JSON, `logs/caddy/access.log` holds Caddy's own lines unchanged, so CrowdSec's Caddy parser can detect attacks on your hosts. Setup is in the Threat Blocking help, including Docker.
- **CrowdSec AppSec:** CrowdSec's web application firewall can inspect requests (Threat Blocking › CrowdSec). Set its URL, turn it on for every host or per host (**Inherit**, **Enabled**, **Disabled**), and choose whether requests are blocked or allowed while it is unreachable. The Build Center has a new **CrowdSec AppSec** module.
- The CrowdSec tab shows whether CrowdSec can read the access log.
- `central_logs: true` in config.yaml keeps CMDdy's own log in the data folder with the others, instead of the system service log.
- **Request details** popup: **Unban** lifts the client's fail2ban bans and CrowdSec decisions, and **Add exemption** puts its address on the fail2ban or CrowdSec whitelist, for every host or only this one.

### Improved

- **Request details** popup: the ban status is in the details, filters are on the left and actions on the right, with matching colours.
- Log files are rotated at 20 MB and compressed. The last 5 are kept, for up to 30 days.
- Docker: the example compose file keeps `/data/logs` in a volume of its own, so another container can read the logs without seeing CMDdy's database and keys.

### Fixed

- **Sign-in portals:** visitors return to the page they came from after signing in, instead of staying on the portal. With **Cookie Domain** blank, the sign-in is now shared with the portal's protected hosts, and the **Sign-In Portals** card warns about hosts on a domain the sign-in can't reach. Apply the configuration once after updating (issue 33).

## [2026.12.28.0201] - 2026-12-28

Full release of everything since 2026.12.24.1652, listed under the 2026.12.27 pre-releases below.

## [2026.12.27.1409] - 2026-12-27

### Added

- **Search** (Ctrl+K, or the button at the top right): finds any page, tab, setting or host by name, opens it and marks the setting. Only what your account may open is listed.
- Scanner detection: **Ban Known Scanner Agents** bans clients whose user agent names a known scanner, from a list you can edit. On by default.
- Scanner detection: **Group Addresses By** counts neighbouring addresses together, so a scan spread over a network is noticed. Off, or /8 to /32 (default /24).
- Scanner detection: missing `.php` pages count as probe requests, so PHP sweeps are banned after a few tries. On by default.
- Scanner detection: **Go Easier on Active Visitors** ignores the missing pages of clients with plenty of successful requests. Off by default.
- fail2ban: a host can be set to **Monitor Only**, which counts towards bans but blocks nobody.
- Help: a **Map of the interface** lists every page, tab, section and setting.

### Changed

- **Threat Blocking → fail2ban** is regrouped into three cards: **Banning** (settings for every ban), **Failed Requests** and **Scanner Detection**.
- fail2ban: a host's choices are now **Off**, **Monitor Only** and **Monitor and Block**. **Off** (before: Disabled) also stops scanner detection on that host.

### Fixed

- **Threat Blocking → Web Firewall**: the **Firewall Events** card is shown again. It was always hidden.

## [2026.12.27.1010] - 2026-12-27

### Fixed

- Leaving a settings, access control or threat blocking page while it was still loading no longer causes an error in the browser.
- Windows: a Caddy path that doesn't exist is reported as missing instead of "not found on the PATH".

## [2026.12.27.0510] - 2026-12-27

### Added

- GeoIP: choose a **Country** or **City** database from MaxMind GeoLite2 (DB-IP Lite stays countries only). With a City database, country filters can also list provinces and states, such as Ontario, Canada. Existing filters work with both.
- Request history: the province of each request, with a **Province** filter under the country, when a City database is in use. **Provinces of Past Requests** (**Threat Blocking → GeoIP**) fills it in for earlier requests.
- Request history: **All | Public | LAN** limits the list, numbers, charts and map to requests from the internet or from your own network.
- The country map zooms and moves, on the Requests page and on the dashboard. Zoomed in, countries split into provinces, large ones first.

### Changed

- The request history database gets a province column at the first start.
- OPNsense: the **Web Ports** tab says that its firewall rules are basic ones. A block rule of yours that matches the same traffic wins, so you may need your own pass rules above it.

## [2026.12.24.1652] - 2026-12-24

### Changed

- A failed Caddy build says why: which two plugins don't fit together (such as Coraza WAF and CrowdSec, which currently need different versions of a library), or that the disk is full, memory ran out, the internet can't be reached, or a plugin version doesn't exist. The reason is in the notification, at the top of the build log and at its end.
- OPNsense: **Web Ports** can only be turned on when CMDdy has a Caddy that works. Until then the tab links to the pages in CMDdy that download or build one.
- OPNsense: the **Web Ports** tab says that its firewall rules only cover ports 80 and 443. Any other port needs your own rule.

### Fixed

- OPNsense: the firewall Rules page loads again on OPNsense 26.1.11 and later while **Web Ports** adds its firewall rules. Upgrading the package is enough.

## [2026.12.24.1513] - 2026-12-24

### Added

- **Restore a Backup** (**CMDdy Settings → History & Backup**): upload a full backup and pick the parts to use, such as hosts, threat blocking, certificates, tunnels, DNS and notifications. The backup may come from another kind of system, for example Debian to OPNsense. This system's ports, the OPNsense web GUI forward and OPNsense's own Local DNS servers are kept, and paths and secrets are converted. Tunnels, Local DNS and Dynamic DNS can stay turned off until the old system is.
- **Include Caddy Builds** in a full backup. They only run on the same operating system and CPU, and CMDdy refuses them anywhere else.
- Setup guide: **Restore a CMDdy backup** on the last step.

## [2026.12.24.0619] - 2026-12-24

### Added

- OPNsense: a **Local DNS** tab on the CMDdy page shows whether CMDdy has this firewall's Dnsmasq and Unbound, and adds them with one click. They arrive ready to use but turned off, with an API key that can only edit host records.
- OPNsense: when Tailscale runs on the firewall, the Web Ports tab fills in its networks and **Allow VPNs on the LAN Address** for you to apply.
- Build Center: **Get from caddyserver.com** opens Caddy's download page with the selected plugins ticked, then takes the downloaded file.
- Uploading a Caddy executable shows its progress, and closing the dialog stops the upload.
- **Download** in a Caddy binary's ⋯ menu (**Settings → Caddy**) saves a built, uploaded or official Caddy to your computer. Administrators only.
- OPNsense: **Forward LAN 80 and 443 to the Web GUI** on the Web Ports tab. Turn it off to keep both ports for your sites and open the web GUI on its own port only.
- OPNsense: **Allow VPNs on the LAN Address** on the Web Ports tab, off by default, shows the web GUI at the LAN address over VPNs that connect from the firewall itself, such as Tailscale.
- OPNsense: **VPN Networks** on the Web Ports tab also shows the web GUI to visitors from a VPN such as Tailscale. Only private networks are accepted, and never one that contains an internet interface's address.

### Changed

- Adding the first DNS-01 provider no longer makes it the default for every certificate. Existing installations keep their default; set **Default DNS-01 Provider** to **None** if some of your domains use another DNS host.
- Each wildcard certificate stores the DNS-01 provider it uses instead of following the default.
- **Download official Caddy** gets Caddy from its GitHub releases and checks the SHA-512 checksum. Caddy's maintainers don't want other software to use the caddyserver.com download service.
- A changed `caddy_bin` in `config.yaml` is picked up without restarting CMDdy.
- OPNsense: the dashboard widget refreshes once a minute instead of every 15 seconds, to use less CPU.
- OPNsense: **Web Ports** only moves the web GUI when it is on port 80 or 443. On any other port it stays where it is, and the page no longer asks for a new one.

### Fixed

- Notifications appear just below the title bar, so they no longer cover **Pending changes · Apply**. Scrolled down, they stay at the top of the window.
- Dashboard: typing in a widget is no longer interrupted when another widget changes its height.
- OPNsense: messages on the CMDdy page are readable in every theme.
- Setting **Default DNS-01 Provider** to **None** no longer stops wildcard certificates. They keep their provider, and domains outside them use the HTTP-01 and TLS-ALPN-01 challenges.
- A host on a wildcard's bare domain (`example.com`) or on a deeper name (`a.b.example.com`) uses the wildcard's DNS-01 provider for its own certificate.
- A file named `caddy` in the data folder, where CMDdy needs a folder, is now named as the problem instead of "not a directory".
- Uploading a Caddy executable larger than 32 MB no longer fails with "request body too large".
- When `caddy_bin` can't be used, CMDdy says why: the file is missing, not executable, or in a folder its account can't open.
- OPNsense: switching the web ports no longer stays at "Moving the web GUI to port 7443" after it worked. The switch now ends, checks both addresses and undoes itself if one doesn't answer.
- OPNsense: a web GUI set to HTTP now shows on both ports 80 and 443 of the LAN address. For one set to HTTPS, port 80 redirects to 443 as before.
- OPNsense: links to the moved web GUI use HTTP or HTTPS as the web GUI itself does, also when the page is open through Caddy.
- OPNsense 25.7: **Use Ports 80 and 443** no longer ends in "Unexpected error, check log for details".
- OPNsense 25.7: only full administrators can save the Web Ports settings, as in later versions.

## [2026.12.24.0147] - 2026-12-24

### Added

- OPNsense: a **CMDdy (Caddy)** dashboard widget with failed and total hosts, bandwidth, requests, fail2ban blocks and certificates.
- OPNsense: the CMDdy page shows at the top whether CMDdy and Caddy run, the hosts and the fail2ban blocks. The page now uses OPNsense's own controls and follows its theme, and its statistics no longer need an API token.
- OPNsense: **Web Ports** on the CMDdy page (Services > CMDdy) puts Caddy on ports 80 and 443 without port forwards. The OPNsense web GUI moves to a port you choose (7443 by default) and still opens at the firewall's LAN address. That host is locked in CMDdy, as are the listening ports, and the internet can't reach the web GUI through it. The switch can add the firewall rules, tests itself and puts everything back if something doesn't answer.
- Local DNS: each server's **Hosts** tab has a **Wildcards** list to also sync names such as `*.example.com` from your wildcard certificates and hosts (none by default). Works with AdGuard Home, Technitium, OPNsense Unbound and Dnsmasq, and OpenWrt (schema v27).

## [2026.12.22.2207] - 2026-12-22

### Changed

- Request History: countries in the summary, its pickers and the Country filter show their name, such as `CA - Canada`. The filter is a searchable list.
- Dynamic DNS updaters: the record lists also offer the names of your wildcard certificates, such as `*.example.com`.

### Fixed

- Request History: the summary card is always in place and shows the loading animation while its numbers are read, instead of appearing late and moving the page. A slow answer to an earlier search no longer replaces a newer one.

## [2026.12.22.0700] - 2026-12-22

### Added

- **CMDdy Agent over a WebSocket:** **+ Add Agent** has a **Connection** choice: WireGuard [TCP/UDP] or WebSocket [TCP]. A WebSocket agent works where UDP is blocked, can use port 443 together with your sites, and accepts any URL path, so it can sit behind a proxy (schema v26). Servers with a shared agent need the new agent before a WebSocket config can be imported.
- **Reconnect** button for each agent in the Agents table: connects to that agent again at once and leaves the others connected.
- An agent that is connected but could not open all of its ports shows a yellow **Partial** status instead of **Error**.

### Changed

- The **Port Tunnel** tab is now called **Tunnels**.
- The **WireGuard Agent** tunnel type is now called **CMDdy Agent**, and **Edit** in the Agents table is **Manage**. The popup lists each forwarded port and where it leads, such as `REMOTE 0.0.0.0:80 > CADDY:http`, with its error if it can't be opened.

### Fixed

- The status of each agent in the Agents table and its **Manage** popup updates every 2 seconds. Before, it stayed as it was when the page was opened.

## [2026.12.22.0537] - 2026-12-22

### Fixed

- Shared port agents: `--config tunnel.json` runs with the exported tunnel. Before, the agent started without any tunnel and never answered. It also warns when its config has no tunnels, and refuses a file name given without an option (such as `--install tunnel.json`) instead of ignoring it.
- Port Tunnel agents: CMDdy connects within about 15 seconds of an agent starting. The wait between tries had grown to two minutes and stayed that long after a connection. An agent that doesn't answer is logged once instead of on every try.
- Docker image: it builds again. v2026.12.21.1400 and v2026.12.22.0438 were released without one because the port agent's source was missing from the build.
- Dashboard: much lower CPU use while it is open. Only the data of the widgets you have added is read, live traffic is sampled only while a live widget is on screen in a visible tab, and a slow refresh no longer overlaps the next one.
- 24-hour request totals (dashboard and statistics API) are counted in two queries instead of twelve and reused for up to 30 seconds.
- Caddy's metrics are read uncompressed over a reused connection, without the unused histogram buckets and profile summaries (`goroutine_profile` and `heap_profile` are gone from `GET /api/profiling`; the profile downloads stay).
- Certificates: leaving or reloading the page while it loads no longer causes a script error.

## [2026.12.22.0438] - 2026-12-22

### Added

- **Shared port agents:** one `cmddy-port-agent` can serve several separate CMDdy instances on a single UDP port. Choose **Shared** in **+ Add Agent**, download the generic agent and `tunnel.json`, and import it on the server with `--import` (new options `--config`, `--import`, `--list` and `--remove`; a running agent picks up changes without a restart). Each instance has its own keys, WireGuard interface and network stack (schema v25).
- Shared agents send web traffic to the CMDdy that serves the hostname, read from TLS, HTTP/3 or the HTTP `Host` header without decrypting it. CMDdy sends its hostnames on connect and after every Apply. **Receive Unmatched Traffic** picks the instance for unknown names, and `allow_hosts` in the agent's config limits what an instance may serve.

### Fixed

- UDP forwards: a client whose connection through the tunnel ended gets a new one with its next packet instead of waiting two minutes.
- Port Tunnel on Windows: a WireGuard tunnel recovers when the other end was not running yet or restarts, instead of staying down.
- Port Tunnel: adding, building or changing an agent no longer resets the Tunnel Type and other settings that aren't saved yet; only the agents table refreshes.
- Threat Blocking: leaving the page while it loads no longer causes a script error.

### Security

- Port agents: while CMDdy builds a dedicated agent, its private keys no longer appear on the Go command line, where other local users on the CMDdy machine could read them from the process list.

## [2026.12.21.1400] - 2026-12-21

### Added

- **Port Tunnel** (was SSH Tunnel) has a **Tunnel Type** choice: Native SSH [TCP], WireGuard [TCP/UDP] (SSH Controlled), WireGuard Agent [TCP/UDP] (manual remote install), OpenSSH [TCP] and PLink [TCP] (offered only when the program is found). The WireGuard types run WireGuard in userspace on both ends (no TUN device or root) and forward UDP too, such as HTTP/3.
- **WireGuard (SSH Controlled):** CMDdy logs in over SSH, uploads an agent built for the server's OS and architecture and starts it for the connection. Each platform is built once per CMDdy version and reused.
- **WireGuard Agent:** an **Agents** table to add, edit, enable, disable, rebuild, download and delete `cmddy-port-agent` services. Each agent is built with its keys, CMDdy's interface and its default port compiled in, and stored until it is deleted (left out of backups). `--install` / `--uninstall` set it up as a service on Linux (systemd), FreeBSD (rc.d), macOS (launchd) and Windows, as an unprivileged `cmddyagent` user. CMDdy controls each agent over SSH inside the tunnel, checks its health, re-resolves its hostname when it fails and skips a second agent on the same address.
- **WireGuard Interface** with **Show** and **Regenerate** (type `REGENERATE`, can change the subnet); agents built for an older key are marked out of sync. Keys are stored encrypted (schema v24).
- **Ports to Forward** is a table with **+ Add Port** and an edit dialog: protocol (UDP with WireGuard types only), agents, remote bind address and port, and the local destination (Caddy's HTTP or HTTPS port, a port your hosts use, or a custom IP and port).

### Improved

- Go builds (custom Caddy and port agents) that fail on a host short of memory are retried once in low-memory mode with `GOMAXPROCS=1`, `GOGC=20`, a `GOMEMLIMIT` from the total (or cgroup-limited) RAM, `-p=1` and no inlining. The Build Center shows the switch with the RAM figures, and a failed retry suggests adding swap on hosts with 512 MB or less.

## [2026.12.16.0715] - 2026-12-16

### Added

- **Redirect** host and route type: enter a target URL or path (Caddy placeholders such as `{uri}` work) and pick the status code (301, 302, 303, 307 or 308). Schema v23 adds the two fields.
- fail2ban **Never Ban These IPs** accepts hostnames. They are looked up every 10 minutes and cached; when a hostname moves to a new address, its old address stays on the list for 6 hours.

### Changed

- Route editor: the **Threat Blocking** tab has its own **Inherit From the Host** / **Specific to This Route** choice instead of following the Access Control tab. Routes that had their own access control keep their own threat blocking (schema v22).

## [2026.12.14.2232] - 2026-12-14

### Added

- Host Threat Blocking tab: **Include Global Bans** in the fail2ban section (on by default, shows how many global bans there are) lets a host with fail2ban Enabled drop only its own bans; it is always on with Inherit global.

### Changed

- Host Threat Blocking tab: GeoIP comes first, and fail2ban and CrowdSec each have their own section with their own Inherit / Enabled / Disabled choice.
- The host's **Bans on This Host** table shows only that host's own bans, five per page, with a search box.

## [2026.12.14.1823] - 2026-12-14

### Added

- CrowdSec: **Use CrowdSec on Every Host** on the CrowdSec tab, and each host's **CrowdSec Blocking** can be **Inherit global** (the default), **Enabled** or **Disabled**, like fail2ban. Hosts that had CrowdSec on are set to Enabled.
- Sites & Routes menu: **Export full Caddyfile without snippets** downloads the configuration with every CMDdy snippet written out in each site block.

### Changed

- The fail2ban and CrowdSec checks are shared, parameterised Caddyfile snippets instead of blocks repeated in every host.
- A single host's Caddyfile download writes everything out in its own block (no snippets), so it reads on its own. Diffs keep the snippet form.

## [2026.12.14.1520] - 2026-12-14

### Added

- fail2ban: **Block Banned IPs on Every Host** on the fail2ban tab turns fail2ban blocking on for every host, and each host's **fail2ban Blocking** can be **Inherit global** (the default), **Enabled** or **Disabled**. Hosts that had fail2ban on are set to Enabled, so nothing changes until the global setting is turned on.
- fail2ban manual bans accept CIDR ranges (IPv4 and IPv6, e.g. `203.0.113.0/24`); Caddy is reloaded automatically when a banned range is added, lifted or expires.

### Changed

- The host's fail2ban option is now a choice that clearly controls blocking of banned clients, instead of a checkbox worded as if it only detected failures.

## [2026.12.13.1428] - 2026-12-13

### Added

- Local DNS can sync to UniFi Network (UniFi OS consoles and self-hosted Network Servers, with an API key or a local admin's username and password) and OpenWrt routers, GL.iNet included (Dnsmasq hostnames through LuCI's ubus API).
- The Local DNS provider form shows only the fields for the chosen sign-in method.

## [2026.12.13.0543] - 2026-12-13

### Added

- SSH tunnel connects, disconnects and failed connection attempts are written to the audit history (once per outage, not per retry).

### Changed

- The SSH Tunnel notification waits until the tunnel has been down for a minute, says how many attempts failed, also covers a tunnel that never connected, and sends "back up" when it recovers.
- A notification channel's When to Notify tab is split into titled sections (Hosts and Backends, Certificates, Bans, Caddy and Configuration, Network and SSH Tunnel, Server Resources, Delivery), each with its events and their thresholds together; bulk editing uses the same layout.

## [2026.12.13.0212] - 2026-12-13

### Fixed
- Docker: building the image with `docker compose ... up --build` produced a container that failed with `exec: "/usr/local/bin/docker-entrypoint.sh": permission denied`; the entrypoint is now copied as executable ([#28](https://github.com/Cerothen/CMDdy/issues/28)). Thanks to [@DENightOne](https://github.com/DENightOne) for reporting it and the fix.

## [2026.12.12.1932] - 2026-12-12

### Added
- Certificates & TLS > **Client Certificates** (admins, off by default): CMDdy runs its own client CA, issues certificates (a new key downloaded once as PKCS#12 or PEM, or signed from a CSR), links them to CMDdy users (the `config.yaml` admin included) and revokes them. Revocations reach Caddy within a minute without a reload through the **caddy-revocation-validator** plugin, now a Build Center option. While the feature is off nothing of it reaches the Caddyfile.
- Host editor > Certificates & TLS > **Client Certificate**: require a certificate from the CMDdy client CA, and optionally allow only some users, groups or certificates (**Allowed Clients**, a searchable multi-select). Plain HTTP requests to such a host are refused, and so is every request when the Caddy build lacks the revocation plugin. Sites & Routes marks these hosts **Client Cert**, **Blocked: needs caddy-revocation-validator** when the build lacks the plugin, or **Client Cert Off** while the feature is off.
- My Account lists the client certificates issued to you, for download.
- Proxy Settings > SSH Tunnel: while the tunnel is connected with a password, **Set up key login** creates an SSH key, adds it to the login's `~/.ssh/authorized_keys` on the server, checks it works, then switches the tunnel to key login and deletes the stored password.
- Setup guide: the SSH tunnel path asks for the public server, user and password or key and turns the tunnel on without leaving the guide.
- Build Center: **Build Caddy** asks whether to use the new build automatically when it finishes. If the enabled plugins lack ones that features in use need, the dialog lists the features that applying the build will disable.

### Changed
- New hosts start with **Skip upstream TLS verification** on (it only affects `https` upstreams). Existing hosts and routes are unchanged.
- Setup guide: getting traffic in now comes before certificates; choosing local or direct while the tunnel is on offers to turn it off; going local keeps the ACME email; Proper Case labels.

### Fixed
- fail2ban: the ban engine no longer counts failures or bans IPs while the running Caddy lacks caddy-fail2ban, manual bans are refused with a pointer to the Build Center, and Threat Blocking shows bans as **Not enforced** instead of listing protected hosts. It resumes once Caddy has the plugin.

## [2026.12.12.0643] - 2026-12-12

### Added
- Notifications: **High CPU**, **High Memory** and **Storage Nearly Full** events for the server CMDdy runs on. CPU and memory must stay above the channel's threshold (90% by default) for **High Use Lasting** (5 minutes); a disk warns at 90% full. A second message follows when use is back to normal. Thresholds are per channel and can be bulk edited.
- Proxy Settings > Caddy: **Memory Limit** sets Caddy's `GOMEMLIMIT` as a size (`512MB`) or a percentage of the system's memory (`50%`, turned into whole MB). Blank means no limit; it applies the next time Caddy starts.

### Changed
- Review before Apply: the changed-host chips at the top jump to that host's part of the Caddyfile diff.
- Switching to a Caddy binary that lacks plugins your settings use now names the missing plugins and asks to confirm. Once confirmed, those features are left out of the generated Caddyfile (the settings are kept) instead of the switch failing.
- Dashboard > Backend Health: the Health Settings link is replaced by a gear that sets the maximum rows (5 by default), the sort column and order (longest down time in 24 hours first by default) and whether only down backends are shown.
- The Caddy process badge was removed from the title bar.

### Fixed
- Unticking X-Forwarded-For, X-Forwarded-Proto or X-Forwarded-Host on a host or route now removes that header (`header_up -X-Forwarded-…`) instead of leaving Caddy's automatic one in place. Hosts or routes saved with these switches off will stop sending them on the next Apply.

## [2026.12.12.0256] - 2026-12-12

### Added
- Command-line commands: `cmddy token create` (an API token for the config.yaml admin or `--user`, written straight to the database), `cmddy status`, `cmddy hosts` (enabled and health per host), `cmddy caddy start|stop|reload` and `cmddy update [--prerelease]`. All but `token create` use the running server's API with `--token` / `CMDDY_TOKEN`. See Configuration > Commands.

## [2026.12.12.0218] - 2026-12-12

### Changed
- Caddyfile diffs (the review before Apply and snapshot comparisons) highlight the words that changed inside an edited line.
- Generated Caddyfile: each host's maintenance page and backend down page are now one `import` line each, using shared snippets (`cmddy_maint_page`, `cmddy_maint_page_bypass`, `cmddy_down_page`) with the page file, matcher and bypass addresses as arguments.
- Generated Caddyfile: each host's GeoIP country filter is one `import cmddy_geoip` line, with the database, allow or deny, and the countries as arguments.

## [2026.12.11.2209] - 2026-12-11

### Changed
- Dashboard layouts, widget settings and the Auto-Refresh choice are saved per user in the database instead of the browser, so they follow you to any device. Layouts saved in a browser before are moved over at the next sign-in.

### Added
- Dashboard: **Requests by Country (Map)** widget. Its gear picks the time range (6 hours to 30 days) and outcome; hover a country for its requests and blocked requests. Updates once an hour.

## [2026.12.11.2110] - 2026-12-11

### Changed
- Request History country map: a note lists the filters the map reflects, and the map is shaded red when the Outcome filter includes a blocked outcome.

### Added
- OpenWrt and GL.iNet packages: `.ipk` for opkg (OpenWrt 24.10 and earlier, GL.iNet firmware) and `.apk` for OpenWrt 25.12+, for aarch64, armv7 and x86_64 routers (no MIPS: the SQLite library doesn't support it). They add a procd service with UCI settings (`/etc/config/cmddy`) and use the OPNsense ports: web interface 10440, Caddy 10080 / 10443. Experimental.

## [2026.12.11.1943] - 2026-12-11

### Added
- Request History: a globe button beside **Countries** opens a world map of the filtered requests, shaded by request count, with each country's requests and blocked requests on hover; click a country to filter on it.

### Fixed
- The **DNS** sidebar page opened an empty view instead of its Local DNS and Dynamic DNS tabs.

## [2026.12.11.1845] - 2026-12-11

### Added
- GeoIP **Automatic Updates**: download the DB-IP Lite or MaxMind GeoLite2 database again every 1, 4, 7, 14 or 30 days (default never) and reload Caddy.

## [2026.12.11.1835] - 2026-12-11

### Added
- GeoIP: **Refresh database** downloads the latest DB-IP Lite or MaxMind GeoLite2 file again and reloads Caddy so it uses it.
- Certificates & TLS > ACME & DNS-01: **DNS Resolvers** sets the name servers Caddy uses for TLS lookups such as DNS-01 propagation checks (Caddy's `tls_resolvers`, Caddy 2.11.2 or newer). Blank uses the operating system's resolvers.
- A new **DNS** sidebar page holds Local DNS and Dynamic DNS (moved from CMDdy Settings; old links still work).

### Changed
- "Server Settings" is now **Proxy Settings**; Dashboard, Sites & Routes and Proxy Settings have new sidebar icons.
- Certificates in Use: a certificate with more than three hostnames or hosts shows "N hostnames" / "N hosts"; click it for the full list.
- The dashboard's Backend Health widget updates values in place and only adds or removes rows when backends change, so the page no longer jumps on every refresh.

### Fixed
- A wildcard certificate for `*.example.com` now also gets `example.com` a certificate from the same DNS-01 provider, unless a host serves the bare domain.
- CrowdSec machine logins with correct credentials were refused: the Local API requires a `name/version` User-Agent, which CMDdy now sends. Refused logins also show the Local API's own message.

## [2026.12.11.1411] - 2026-12-11

### Added
- The SSH tunnel's built-in client runs its health check through a Unix socket on the server where it can, so no TCP port is taken there and only the SSH user can reach it; it falls back to the loopback check port otherwise.
- The SSH tunnel's server check works with Windows OpenSSH servers (netstat under cmd), with Windows-specific fixes for sshd_config, restarting sshd and the firewall.
- Dynamic DNS lookups through the SSH tunnel work on Windows OpenSSH servers, with curl.exe under cmd.

### Changed
- README trimmed to an overview, quick install and a documentation table of contents; its detail moved to new Features, Installation, Configuration and Third-party software and legal notices pages, and into Getting started, Security and Application settings.
- CI runs the Caddy validation tests in parallel and starts cross-builds without waiting for tests.

### Fixed
- CI and release builds fall back to direct module downloads when the Go module proxy drops a download.

## [2026.12.10.2347] - 2026-12-10

### Added
- Dashboard widgets for Local DNS servers, the public IP, DDNS updaters, public IP changes and recent notifications (admins only).
- Dynamic DNS records are picked from your hosts' hostnames in a searchable list, and any other host name can be typed in.

### Fixed
- Clicking elsewhere while a picker list is open no longer misses the click when the list closes.

### Security
- Go 1.27.5 and golang.org/x/net v0.64.0 (net/http, HTTP/2 and encoding/json advisories GO-2026-7037, -7038, -7049, -7051, -7052).

### Changed
- Local DNS host selection and sync schedule are set per server, on new Hosts and Schedule tabs of the server dialog; existing servers keep the old shared values (database schema v14). Hosts are picked from a searchable list instead of a wall of checkboxes.
- README and docs screenshots retaken, each in a different theme, with new shots of Local DNS, Dynamic DNS and Error Pages.

## [2026.12.10.2216] - 2026-12-10

### Added
- Dynamic DNS (CMDdy Settings > Dynamic DNS, admins only): IP lookup providers (ipify, icanhazip, Cloudflare trace, any custom URL read by regex or JSON path, optional internal IPs) and the SSH tunnel's server, asked first while the tunnel is enabled (curl, wget, python3, python2 or python there). DDNS updaters keep A/AAAA records up to date through 13 DNS host APIs (libdns, with credentials from Certificates or entered), DynDNS2 or a custom URL. New IP Changed and DDNS Failed notification events.
- Local DNS sync (CMDdy Settings > Local DNS, admins only): keeps A/AAAA host overrides for your hostnames on any number of AdGuard Home, Pi-hole v6, OPNsense Unbound, OPNsense Dnsmasq and Technitium servers, pointing at the detected or entered LAN address. Include or exclude hosts, sync on an interval, after applying or by hand. CMDdy only changes or removes records it created; others are listed and left alone. Failed syncs send the new Local DNS notification event.

### Fixed
- The main-branch release failed when the dev pre-release for the same version already existed; it now promotes that pre-release to the latest full release.
- WebSocket clients that send data without waiting for a close reply are dropped.

### Changed
- CI and CodeQL skip pushes and pull requests that change only release notes or CHANGELOG.md.
- The live stats WebSocket, YAML parsing and two-factor codes use maintained libraries: coder/websocket, go.yaml.in/yaml/v3 and pquerna/otp.

## [2026.12.09.1743] - 2026-12-09

### Added
- Custom HTML error pages can be stored on disk (Server Settings > Error Pages > Page Storage, admins only): each page then takes a file path (default `error-pages/<code>.html` in the data folder) that Caddy reads on every request, so the files can be edited without an apply.
- Sites & Routes filters hosts by backend status: Up, Down or Not Monitored.
- With notes hidden in the host list, a Notes badge shows a host's or route's notes on hover.

### Changed
- Host badges mark only the exceptions: Not Force HTTPS and Not HSTS replace the Force HTTPS and HSTS badges.
- Every web host's Caddyfile holds the maintenance page, so switching maintenance on needs no Apply; the "Keep the maintenance page in this host's Caddyfile" option is gone.
- The Server Settings tab "Unknown Hosts & Error Pages" is now "Error Pages".
- The fail2ban Bans card is now the last card on Threat Blocking > Overview.

### Fixed
- Maintenance page answers are no longer counted as errors: request history files them under a new Maintenance page outcome, and host statistics and site error counts leave them out.
- Requests to unknown hostnames (the fallback on the HTTP and HTTPS ports and names under a wildcard certificate) now get the global threat checks: fail2ban bans, CrowdSec, the GeoIP filter, the web firewall and the global rate limits, in the usual order (dropped connections, then 403, then 429).
- HTTP requests that are only redirected to HTTPS now run the host's checks that close the connection (fail2ban, CrowdSec, GeoIP or an IP access list set to drop) before the redirect.

## [2026.12.09.1416] - 2026-12-09

### Changed
- Smaller generated Caddyfile: custom error pages, maintenance and backend-down page handlers, the web application firewall and a host's access rules inherited by several routes are written once as snippets and imported where they apply.

## [2026.12.09.0152] - 2026-12-09

### Added
- fail2ban bans can be extended from the row menu (15 minutes to 30 days, or permanent), and filtered by status, host, source, ban length and text.
- Global TLS versions on Certificates & TLS > ACME & DNS-01; hosts inherit them by default or pick their own (including "Caddy default").
- On-demand TLS: a global switch with an optional rate limit (interval and burst, enforced by CMDdy's ask endpoint) and a per-host Inherit / Enabled / Disabled choice.

### Changed
- The fail2ban Bans card moved to Threat Blocking > Overview. It no longer redraws on every refresh; a Refresh button turns on when bans change.
- ACME & DNS-01 page uses Card > Section > Option; Renewal Threshold sits beside Let's Encrypt Certificate Lifetime on wide screens, and the Public certificates badge moved to the card's top right corner.

### Fixed
- The Scanner Detection card did not show on the fail2ban tab.

## [2026.12.08.2251] - 2026-12-08

### Added
- fail2ban scanner detection: bans clients that request probe paths (.env, .git, phpinfo, cloud keys), sweep missing paths, or hit unknown hostnames, IPs and ports. Configurable on Threat Blocking > fail2ban.
- Custom error pages (Server Settings > Unknown hosts & error pages): built-in page, own HTML or redirect for 401, 403, 404, 429, 500, 502, 503 and 504, a built-in unknown-host page, page variables such as {{host}} and {{client_ip}}, and a Preview on every card.
- Requests summary: each top list shows 5 entries, with a picker for one or more of the top 100; Status, Client IP, Country, Path, User and the new Hostname filter take comma-separated lists.
- Status page appearance: theme, accent colour, logo, footer, reload interval, custom CSS, and a Preview of unsaved changes.
- Notifications built on the notify library: 30+ providers (Slack, Telegram, Teams, Matrix, Pushover, SendGrid, Twilio, PagerDuty and more) plus a raw HTTP request with {title}/{message} variables.
- Notification channels table with an Add Provider dialog (Connection, When to Notify, Notes & Colour, History tabs) and bulk Edit When to Notify with "No Change" per setting.
- Notification history kept in the database, per channel and overall, with a retention setting (default 30 days).

### Changed
- Blocking rules run from the hardest response to the softest: abort, then 403/404, then 429 rate limits (also in "Why was this blocked?").
- Settings split into Server Settings (Caddy, SSH tunnel, unknown hosts & error pages) and CMDdy Settings (updates, Web UI, SSO, history); old links still work.
- Caddy settings grouped into titled sections; HTTPS upgrade moved into Listening Ports; status page tab uses Card > Section > Option.
- SSH Tunnel card shows status light, process ID and Tunnel stats at the top right; its log and statistics cards are gone (Logs page and dashboard widgets have them).

### Removed
- Live log cards on the Caddy and SSH Tunnel settings tabs.
- The global "When to Notify" card: events and thresholds are now set per channel (existing channels keep the old global values).

### Fixed
- gorilla/websocket updated for GO-2026-6278.
- Stacked card header text no longer takes 280px of height on narrow screens.

## [2026.12.07.0755] - 2026-12-07

### Added
- Regular expression path matching for routes.
- Tabbed Logs page (Audit Log, Caddy Logs, Tunnel Logs); optional Caddy and tunnel log files (off by default).
- GitHub link on the Help home page.
- Linked Sites & Routes hosts for sign-in portals; CONFLICT badge for hosts sharing an address.
- Help link on Sites & Routes.

### Changed
- Caddy admin API on a Unix socket on every supported OS.
- Custom code, templates with code and plugin installs are admin-only.
- SHA-256 logged for Caddy binaries; no HTTPS→HTTP download redirects.
- Apply hidden when nothing differs; tighter sidebar; Top sites card removed.
- One role per line in security dialogs; new IP lists match client_ip by default.

### Fixed
- Sites could expose the data folder or Caddy's admin API.
- API tokens could reset another user's 2FA.
- Route "Record Requests: Off" ignored for blocked requests.
- Windows protected-path checks for driveless paths and unix//C:/ sockets.

## [2026.12.06.2039] - 2026-12-06

### Added
- 403 or connection-close response for fail2ban, CrowdSec and GeoIP blocks.
- Trusted proxies setting for Caddy.
- Request history options on every route.
- OPNsense package for FreeBSD 15.

### Changed
- Blocked requests record how they were rejected.
- Clearer MaxMind 401 error; MaxMind fields ignored by password managers.

### Fixed
- Aborted blocked requests no longer counted as 5xx server errors.

## [2026.12.06.0649] - 2026-12-06

### Added
- Status page linked to a "Status Page" host.
- "Inherit from host" route type.
- Open WebSocket count and WebSocket clients tab in host statistics.
- Per-host revert of unapplied changes.

### Changed
- Caddyfile kept out of the filesystem; config loaded through the admin API.
- Host reorder marks only the moved host pending.
- Dashboard defaults, grouped Add Widget list, Auto-Refresh placement, in-place refresh.
- Host badges with "+ More" on access and certificate tables; add buttons in card headers.
- Caddy binaries: plugin badge overflow, running binary highlighted.

### Fixed
- WebSockets excluded from response times.
- Row menus covered by the sticky actions column in the binaries table.
- Playwright test dependency bumped to 1.55.1 (security).

### Removed
- Bypass paths (migrated to Inherit-from-host routes).

## [2026.12.03.0031] - 2026-12-03

### Added
- Sites & Routes clear-all-filters button.

### Changed
- GeoIP tab options in titled sections inside cards.
- MaxMind download errors include MaxMind's reason.

### Fixed
- "Why was this blocked?" removed from the host Statistics popup.

## [2026.12.02.2227] - 2026-12-02

### Added
- Sites & Routes Features filter, clickable hostnames, foldable Layer 4 / HTTP(S) groups.
- Backend Health widget Open button; `hostnames`, `tls_mode` and `type` in /api/health/summary rows; `route_features` on /api/hosts items.

### Changed
- Host feature badges only for host-set (non-inherited, enabled) settings; route-only features get one route-coloured badge.

### Fixed
- /api/access-usage counts items linked by a route's own access settings.
- Auto table filters survive refreshes; dashboard widget removal page error.
- Caddy health checks use the `health_headers` block for the Host header.

## [2026.12.02.2033] - 2026-12-02

### Added
- Responsive dashboard grid (GridStack.js 14.1.1, vendored): 12/6/1 columns, edge and corner resizing, auto height.
- Style guide primitives: info popovers, searchable selects, secret show/hide, copy buttons, fold cards, skeletons, empty states, pager, unsaved-changes guard.
- STYLEGUIDE.md and AGENTS.md.

### Changed
- Proper Case labels with explanations in info popovers; case-insensitive translation lookups.
- Validation uses validator.js 13.15.35 (vendored) with inline errors; busy spinners on mutating buttons.
- Theme tokens replace literal colours; tabs show plugin status as a dot; sticky row actions, monospace addresses, table filters.

### Fixed
- Phone menu stays fixed while open and locks the page behind it.

## [2026.12.02.1744] - 2026-12-02

### Added
- Dashboard "Why was this blocked?" widget and POST /api/test-request (host by hostname).
- Ban IP / Extend ban in the request detail popup; POST /api/threat/bans accepts extend.

### Changed
- Blocked-request explainer follows the Caddyfile order, reads WAF events, explains recorded requests by request_id with a drift notice; moved from the host editor to host statistics.
- Compact plugin tables on the Build page.

### Fixed
- Host stats bucket by log timestamp, normalise Host headers, reload hostnames on apply, and requeue rows on failed writes (also request history).

## [2026.12.02.1541] - 2026-12-02

### Added
- Health check types per host kind: HTTP Active, HTTP Passive and L4 Passive (native Caddy), TCP Connect, Ping.
- Four reload modes for the backend down page (temp_caddyfile default, clean_only, apply_all, disabled).

### Changed
- Default health check is TCP Connect; layer 4 UDP hosts default to off.
- Health settings split into per-type defaults and a down page card; global HTTP path removed (health_uri per host).
- Database migration 5 fits saved health checks to the allowed types.

### Fixed
- Inherit Parent routes no longer run a duplicate health check.
- Sites & Routes row menus stay open across background refreshes.

## [2026.12.02.1256] - 2026-12-02

### Fixed
- Release build for 2026.12.02.1242 failed; this release ships its changes.

## [2026.12.02.1242] - 2026-12-02

### Added
- Bulk export, re-issue and delete for stored certificates.
- Upload a validated Caddy executable or download the official one (Settings > Caddy and the setup guide).
- Cancel a running Caddy build.

### Changed
- Certificate and Caddy binary rows show two buttons and a menu.
- Caddy binaries table moved to Settings > Caddy (paged, in-use pinned, modules per binary); Build Center cards removed.
- Builds show in the build notification with a log dialog.
- Default health check is HTTP (run by Caddy); layer 4: TCP for TCP hosts, off for UDP hosts.

## [2026.12.02.0439] - 2026-12-02

### Fixed
- Live traffic WebSocket no longer sends a second close frame.
- Release build for 2026.12.02.0422 failed; this release ships its changes.

## [2026.12.02.0422] - 2026-12-02

### Fixed
- Plain HTTP upstreams on port 443 (and HTTPS on 80) no longer break the reload.
- No more Caddy warnings about unnecessary X-Forwarded-* header_up lines.

### Added
- Host import/export JSON format reference (docs/host-json-format.md).

## [2026.12.02.0232] - 2026-12-02

### Security
- go-jose updated to v4.1.6 (GHSA alerts: JWK RSA DoS, JSON and CBC-HMAC panics).

## [2026.12.02.0229] - 2026-12-02

### Fixed
- Phone tab bars no longer cover page content.

## [2026.12.02.0207] - 2026-12-02

### Added
- Dashboard SSH tunnel log widget.

### Changed
- Settings > Caddy / SSH tunnel: live log card is second and folds into a title bar (closed by default).
- Phone layout improvements (media queries only).

### Fixed
- Mobile browser bars now hide while the phone menu is open.
- "Insert before" only within the selection's host group (Layer 4 / HTTP).

## [2026.12.02.0056] - 2026-12-02

### Added
- Packaged installs (.deb, .rpm, Arch, OPNsense/FreeBSD) update from the web UI without root: a root helper (systemd `cmddy-update.path`, cron on FreeBSD) installs the requested release from a spool folder.

### Changed
- `cmddy --update` checks a downloaded package is the cmddy package before installing it.

## [2026.12.02.0027] - 2026-12-02

### Added
- Reset to a fresh install (TOTP or password confirmation); configurable snapshot limit (default 50) with pinning; 19 dashboard widgets including host CPU, memory, storage, network and load.

### Changed
- First-run installed flag stored in the database instead of config.yaml; paged, newest-first configuration history.

### Fixed
- Same-second snapshots listed out of order after pruning.

## [2026.12.01.2306] - 2026-12-01

### Added
- `installed` flag in config.yaml, set once the first-run setup wizard is completed.

### Changed
- Setup wizard opens at every admin sign-in until completed; building the first Caddy can't be skipped, later steps can. Upgraded installs with users or hosts are marked installed.

### Fixed
- First-run setup wizard not showing on new installs.

## [2026.12.01.2240] - 2026-12-01

### Added
- Customizable dashboard widgets; downloaded IP blocklists (URL) for access lists; recent releases list with install/downgrade on Settings > Updates; Caddy Supervisor, stats dialog and live logs on Settings > Caddy; database schema versioning with pre-upgrade backups.

### Changed
- Host dialog stages route changes until the host is saved; tunnel stats and certificate import in dialogs; built binaries card moved up; foreign keys for host links; audit log pruned after a year; plugin docs link to official documentation.

### Fixed
- Self-update crash after a failed re-check, missed and repeated automatic installs, endless "installing" on package updates; user rename losing two-factor, passkeys and tokens.

## [2026.12.01.2011] - 2026-12-01

### Added
- Several DNS-01 providers (default + per wildcard); certificate import with expiry notifications; delete certificates; renew wildcards; renewal window setting.
- Sites & Routes list options (Settings > Web UI) and nested routes in the list.
- Request History explains why a request was blocked or let through.
- Sticky build progress away from the Build Center.
- Admin controls for a user's theme, language, API tokens and two-factor sign-in.

### Changed
- Granite is the default theme; language is saved per user.
- Missing-plugin banners at the top of global settings tabs; GeoIP country filter card; route health on a Monitoring tab; Monitoring tab order; host Force HTTPS greyed out when forced globally; selected hosts stay visible while filtering; API token scope selects; centred help.

### Fixed
- Setup guide closable before Caddy was built; dashboard log colours; clipped sidebar brand.

## [2026.12.01.1610] - 2026-12-01

### Added
- Layer 4 UDP hosts share HTTPS ports with HTTP/3 (caddy-l4 packet conn wrapper).
- Security tests: Caddyfile quoting fuzz test, hostile host fields (generator and real Caddy), save-time validation, auth middleware, token limits, WebSocket, help-file traversal, zip slip, status page escaping.
- Route smoke tests (every API route, malformed bodies), admin lifecycle tests, Caddy supervisor test.

### Changed
- CI caches Go tools and Playwright; screenshots reuse the test Caddy; coverage table in the job summary; unit tests on Linux and Windows only.

### Fixed
- Caddyfile injection through Unicode spaces in single-token fields.
- Values with a backtick plus \" or a trailing backslash broke out of their quotes.
- Bad plugin module path and unknown profile type return 400, not 5xx.

## [2026.12.01.1451] - 2026-12-01

### Added
- Caddy-run HTTP(S) health checks read from Caddy's metrics; TCP/ping/L4 stay with CMDdy.
- Internal health-checked forward-auth proxy per provider (Unix socket, loopback on Windows); sign-in down page and state.
- Host states up / partial / sign-in down / down in dashboard, sites, status page and API.
- Routes: load balancer, upstreams, upstream request headers, health check.
- Bulk Actions menu on Sites & Routes, including zip export.
- Per-host status page options; global include-all/none default.
- Forward-auth health check path.

### Changed
- Statistics API moved to /api/stats in the automation API; static key is read-only to statistics.
- API reference as one sectioned table.

## [2026.12.01.1446] - 2026-12-01

### Added
- Layer 4 hosts on ports shared with HTTP sites, as a caddy-l4 listener wrapper (unmatched connections go on to HTTP/TLS).
- Sites & Routes: Layer 4 group above HTTP(S); reordering only within a group.

### Changed
- Catch-all L4 matchers refused on ports shared with HTTP sites.
- L4 host cards say "Can't start" when Caddy lacks caddy-l4.
- Tests use one prebuilt Caddy, cached weekly in CI.

### Fixed
- Reload retry while Caddy's admin API starts; Docker build; config.yaml admin theme; late settings render; CodeQL alerts.

## [2026.12.01.0520] - 2026-12-01

### Added
- Date-based versions (vYYYY.MM.DD.HHmm); updater orders them after the 0.1.0 betas.
- `cmddy --update` command (stop service, install, start service).
- In-app updates of package installs when CMDdy may run the package manager; a permission message otherwise.
- Eight more colour themes, including AMOLED Black, Obsidian and Granite.
- OPNsense service page status dashboard from the Statistics API.

### Changed
- Theme picked in My account and saved per user.
- Pending hosts: thicker border only; selected hosts: tinted background.
- Sign out from the sidebar only, with a confirmation.
- Sidebar brand centred, larger, aligned with the title bar.

## [0.1.0-beta.5] - 2026-12-01

### Added
- Global GeoIP country filter with per-host / per-route inherit, none, allow-list or block-list.
- Sites & Routes: insert selected hosts before another host; bulk colour.
- Named colour themes replacing the light/dark toggle.
- SSH tunnel status in the sidebar.
- Help links on global settings tabs.

### Changed
- Import findings go to a separate Record Import Information field, not the host's notes.
- Username badge opens My account as a dialog.
- Build Center: plugin categories and search, background builds with progress, setup guide builds Caddy first.

## [0.1.0-beta.4] - 2026-12-01

### Changed
- OPNsense package: web UI on port 10440 instead of 8443 (existing default configs are moved on upgrade).
- `--init-config` honours `--listen`.

### Fixed
- OPNsense package: install no longer fails and the service starts when `/var/log` is full; all directories
  are created at install and logging falls back to `/var/db/cmddy/log`, then syslog.

## [0.1.0-beta.3] - 2026-12-01

### Added
- Update check in **Settings > Updates** (second tab): scheduled checks of the GitHub releases (interval 1 to
  720 hours, or off), stable or pre-release channel, notify or install automatically, **Check for updates** and
  **Update now**.
- Self-update for release archives: the archive for the running OS and architecture is verified against the
  release's `SHA256SUMS`, test-run with `--version`, swapped in, and CMDdy restarts (exec in place on Unix,
  service recovery on Windows). Package, Flatpak and container installs are notify-only.
- `update_available` notification event and `GET/PUT/POST /api/updates…` API (admins only).

## [0.1.0-beta.2] - 2026-12-01

### Added
- 31 DNS-01 providers (was 6), among them Azure, Google Cloud DNS, Hetzner, OVHcloud, Gandi, GoDaddy, IONOS,
  deSEC, PowerDNS and RFC 2136. The TLS page, the Build Center and the missing-plugin notes share one catalogue.
- Certificate issuance diagnostics: hostnames without a certificate show as Obtaining or Not issued, and
  certificates that are not issued, not renewing or expired show Caddy's last ACME error (with secrets removed).
- Firewall events and false-positive tuning: Threat Blocking lists the requests Coraza scored, explains which
  rules matched and where, and adds a narrow exclusion (host, path prefix, variable) in one click.
- Light and dark themes. The switch in the top bar cycles System, Light and Dark; System follows the operating
  system and the choice is kept per browser.
- Brand identity: logo on the sign-in page, icon in the sidebar and browser tab, brand colour palette.

### Changed
- A release is published by pushing `docs/releases/<tag>.md` to `dev`; the workflow creates the tag.

## [0.1.0-beta.1] - 2026-12-01

### Security
- DNS provider credentials and the settings that hold client secrets, tokens and passwords are encrypted at
  rest (AES-256-GCM, key in `secret.key` next to the database). Existing values are encrypted on their next
  save. Back up `secret.key` with the database.
- OpenID Connect sign-in now uses the maintained `coreos/go-oidc` and `golang.org/x/oauth2` libraries instead
  of hand-written token checks.
- Viewers can no longer create, change, import or delete shared templates.
- The logout cookie now carries `SameSite=Strict` and `Secure`.
- Added `SECURITY.md` with a private reporting process.

### Changed
- Go module path is now `github.com/Cerothen/CMDdy`.
- Flatpak app ID is now `io.github.cerothen.CMDdy`. Existing Flatpak installs keep their data under the old ID.
- The `internal/uitls` package (web UI TLS) is renamed `internal/webtls`.
- Flatpak, OPNsense, Windows on ARM and macOS are marked experimental.

### Fixed
- Data race when the web UI listener closed.
- `docker build` failed because the embedded docs were not copied into the image.

### Added
- Continuous integration: tests on Linux, Windows and macOS, linting, `govulncheck`, `gosec`, CodeQL,
  cross-builds and Caddyfile validation against real Caddy builds. Dependabot for dependencies.
- Tests that walk every API route for authentication and permission checks, and tests for sign-in, logout,
  cross-site request refusal and two-factor sign-in.
- Security tests for API token scopes, lockout, session fixation, path traversal, SQL injection probes,
  oversized bodies and secret leaks.
- End-to-end tests that drive a real Caddy through CMDdy (proxying, IP lists, rate limits, WAF, basic auth,
  refused configuration injection) and Playwright browser tests of the web UI.
- Release workflow that builds every binary and package on GitHub and publishes the Docker image to GitHub
  Packages.
