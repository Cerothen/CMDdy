# Application settings

Three sidebar pages hold what applies to the whole installation:

- **Proxy Settings** (`#/settings`): Caddy itself, how it is reached and what refused or unmatched requests
  get. Tabs **Caddy**, **SSH tunnel** and **Error pages**.
- **CMDdy Settings** (`#/cmddy`): CMDdy's own options. Tabs **Updates**, **Web UI**, **Single sign-on**,
  and **History & backup**.
- **DNS** (`#/dns`, administrators only): **[Local DNS](local-dns.md)** and **[Dynamic DNS](ddns.md)**.

Old links to `#/settings/<tab>`, `#/cmddy/localdns` and `#/cmddy/ddns` still open the right tab. Settings that
belong to a feature (fail2ban, health checks, notifications…) live on that feature's page instead, so each
setting has one home. Every tab is split into titled sections, and sections that need a plugin say so in
their title.

Some settings are only in `config.yaml` because CMDdy needs them before the database opens (listen address,
paths, the superuser). See [config.yaml](configuration.md#configyaml).

The colour theme is not a setting: each user picks it under **My account** (the username badge at the bottom
of the sidebar). There are sixteen named themes, including AMOLED Black, Obsidian and Granite, plus System,
which follows the operating system. The choice is saved to the user's account and follows them to every browser.

## Caddy

- **Caddy process:** start, stop, restart and reload Caddy; start Caddy automatically when CMDdy starts; restart
  it automatically if it crashes.
- **Memory limit:** Caddy's soft memory limit (`GOMEMLIMIT`), as a size (`512MB`) or a percentage of the
  system's memory (`50%`, turned into whole MB when Caddy starts). Blank means no limit. It applies the next
  time Caddy starts.
- **Listening ports:** the main HTTP and HTTPS ports (80 and 443 by default). Each host can add its own
  [listeners](sites-and-hosts.md#listeners). **HTTPS upgrade** here forces every HTTP(S) host to redirect HTTP
  to HTTPS.
- **Trusted proxies:** upstream proxies (IP addresses, CIDR ranges or `private_ranges`, one per line) whose
  `X-Forwarded-For` Caddy believes (`trusted_proxies static`). Request history, logs and access lists set to use
  the client IP then see the visitor's address instead of the proxy's.
- **Applying changes:** show the changes and check them with Caddy before applying (recommended).

Caddy's live log is on the **Logs** page (and the Live Caddy Logs dashboard widget).

## Updates

Administrators only. CMDdy checks the releases of [github.com/Cerothen/CMDdy](https://github.com/Cerothen/CMDdy/releases).

- **When a new release is out:** *Off* (check only with **Check for updates**), *Check and notify* (default:
  the audit log and the **A new CMDdy release is available** notification event, once per release) or
  *Check and install automatically*.
- **Channel:** stable releases only, or pre-releases as well. Versions are dates (vYYYY.MM.DD.HHmm, UTC); newer dates are newer releases.
- **Check every:** 1 to 720 hours (default 24). The first check runs a couple of minutes after start.
- In *install automatically* mode a newer release found by a scheduled or manual check is installed once; if
  that install fails it is not retried until a newer release appears (or you press **Update now**).
- **Recent releases** lists the 8 newest releases and pre-releases with their notes. **Install** installs that
  release. An older release is a downgrade: CMDdy warns first, because downgrading is not supported and might
  break things (back up the data folder).
- **Update now** is enabled when a newer release is known. CMDdy downloads the archive for its OS and
  architecture, checks it against the release's `SHA256SUMS`, runs it once with `--version`, replaces its
  executable (the old one is kept as `cmddy.old` until the next start on Windows), and restarts with Caddy.
  Under systemd, launchd and rc.d the process keeps its PID; a Windows service is restarted by its recovery
  actions.
- Package installs (.deb, .rpm, Arch, OPNsense) update without root: CMDdy writes the release tag to
  `/var/spool/cmddy-update` and the package's root update helper (`cmddy-update.path` on systemd, a cron job on
  OPNsense / FreeBSD) downloads that release itself, checks its SHA256SUMS and package name, installs it and
  restarts CMDdy. CMDdy keeps `NoNewPrivileges`; the result is in `/var/lib/cmddy-update/status.json`
  (`/var/db/cmddy-update` on FreeBSD). Turn it off with `sudo systemctl mask --now cmddy-update.path`. Alpine,
  and packages without the helper, update when CMDdy runs as root or has passwordless sudo; otherwise run
  `sudo cmddy --update` on the server.
- **`cmddy --update`** (command line) downloads and verifies the newest release (`--prerelease` to include
  pre-releases, `--update-to <tag>` for a specific one), stops the CMDdy service, installs it the way CMDdy was
  installed (package manager or executable replacement) and starts the service again.
- Flatpak, containers (pull the new image) and folders CMDdy's account can't write to are only notified, with
  how to update them. Development builds (`dev`) never see a release as newer.

## Error pages

![Error Pages](screenshots/error-pages.png)

Each page has a **Response** dropdown and a **Preview** button (top right of its card) that shows it with sample
values. The pages are global: every host uses them.

- **Unknown hosts:** what a request for a name you have not configured gets: Caddy's default, a plain 404, the
  built-in page, your own HTML, a redirect, or no response. It also answers names under a wildcard certificate
  that no host uses.
- **401, 403, 404 and 429:** what CMDdy's refusals send: sign-in required (401), blocked by IP rules, LAN-only,
  access lists, country filters or threat blocking (403), missing files and "hide as 404" rules (404), and rate
  limits (429). Choose Caddy's plain text, the built-in page (title and message), your own HTML or a redirect.
  Responses set to close the connection stay that way.
- **500, 502, 503 and 504:** errors Caddy raises itself: an internal error, a backend it can't reach or that
  sends a broken answer, no backend available, or a backend that takes too long. A backend's own 5xx responses
  pass through unchanged, and a host's Backend Down page (Health Checks) or the sign-in unavailable page wins
  where it applies.
- **Page variables:** titles, messages and HTML can use `{{host}}`, `{{path}}`, `{{uri}}`, `{{method}}`,
  `{{client_ip}}`, `{{time}}`, `{{status}}`, `{{status_text}}`, `{{title}}` and `{{message}}`. Caddy fills them
  in for each request, HTML-escaped. Anything else in the page is sent as written.
- **Page storage:** Custom HTML pages are written into the Caddyfile by default. Turn on **Store Custom HTML
  Pages on Disk** (admins only) and each Custom HTML page gets a **File Path** instead of the HTML box, so you or
  another program can edit the file. Leave the path empty for `error-pages/<code>.html` in the data folder
  (`unknown.html` for unknown hosts), or give the full path to an `.html` or `.htm` file outside the data folder.
  A missing file is created from the page's current HTML; an existing one is never overwritten. Caddy reads the
  file on every request, so edits show without an apply. In files, write variables as Caddy template actions
  between `[%` and `%]`, such as `[% .Req.Host | html %]` (a new file already has them). Built-in pages and
  redirects always stay in the Caddyfile.

## Tunnels

![Tunnels](screenshots/tunnels.png)

For servers without a public IP. A server that has one listens on the forwarded ports (80 and 443, or any) and
sends each connection through a tunnel to Caddy here. The **Tunnel Type** picks how:

| Type | Carries | On the remote server |
| --- | --- | --- |
| **Native SSH** (recommended for TCP-only Caddy) | TCP | Nothing: CMDdy's own SSH client asks sshd for the forwards. |
| **WireGuard (SSH Controlled)** (recommended for TCP and UDP) | TCP, UDP | Nothing to install: CMDdy logs in over SSH, uploads a small agent built for the server's OS and architecture to `~/.cache/cmddy` and starts it for the connection. |
| **CMDdy Agent** (manual remote install) | TCP, UDP | A `cmddy-port-agent` service per server, downloaded from CMDdy and connected with WireGuard (TCP and UDP) or a WebSocket (TCP). |
| **OpenSSH** / **PLink** (separate binary) | TCP | sshd, like Native SSH; offered only when the program is found. |

The rest of this section describes the SSH types; see [WireGuard types](#wireguard-types) for the others.

- **Built-in SSH client** (default) passes each visitor's real IP to Caddy with the PROXY protocol, so IP rules,
  GeoIP, bans, rate limits and logs see the real visitor. The system OpenSSH or PuTTY plink can be used instead.
- **Key or password** sign-in; the server's host key is remembered on first connect. While the tunnel is
  connected with a password, **Set up key login** creates an Ed25519 key in `tunnel/`, adds it to that login's
  `~/.ssh/authorized_keys` on the server (needs a POSIX shell there), checks that the server accepts it, then
  switches the tunnel to key login and deletes the stored password.
- **Server check:** on connect, CMDdy checks over SSH that each forwarded port listens on the public address and
  explains how to fix it if not.
- **Firewall check:** over the same SSH login, CMDdy reads the server's iptables and nftables rules (including those
  of ufw and firewalld) and warns in **Tunnel stats** when one blocks a forwarded port or the **WireGuard UDP Port** of
  the SSH Controlled type, with the command that allows it. CMDdy changes nothing on the server. Reading the rules
  needs an SSH user that is root or can use `sudo` without a password. It works on Linux servers only, leaves out
  rules it can't judge (rate limits, address lists), and can't see a cloud firewall at the hosting provider.
- **Health check through the tunnel:** a round-trip echo and a check that Caddy answers. With the built-in
  client the echo goes through a Unix socket on the server (`/tmp/cmddy-check-<user>-<port>.sock`, readable only
  by the SSH user), so it takes no TCP port there; where the server can't forward Unix sockets (Windows OpenSSH,
  or `AllowStreamLocalForwarding no`) and with the system clients it uses a loopback-only port (37583 by default).
  The forwarded ports themselves are always TCP, since visitors connect to them over the network.
- **Status at a glance:** the Tunnels card shows a status light, the SSH client's process ID and a
  **Tunnel stats** button (status and history). The tunnel's log is on the **Logs** page; the SSH Tunnel
  dashboard widgets show the same live.
- **Audit history and notifications:** connects, disconnects and failed connection attempts go to the audit
  history (the first failure of an outage only, not each retry). When the tunnel stays down for a minute, the
  **SSH Tunnel** notification event sends "SSH tunnel down" with the number of failed attempts and the last error,
  and "SSH tunnel back up" when it reconnects; a quick reconnect stays quiet.

The server needs `AllowTcpForwarding yes` and `GatewayPorts clientspecified` in `sshd_config`. See
[Remote server setup](#remote-server-setup).

### WireGuard types

![A tunnel agent's ports and status](screenshots/tunnel-agent.png)

The WireGuard types need no TUN device or root on either side: both ends run WireGuard in userspace
(wireguard-go on its own TCP/IP stack, MTU 1280, keepalive every 25 seconds). CMDdy dials the server, so
nothing has to be opened at home. TCP connections reach Caddy with a PROXY header carrying the visitor's
address, like the built-in SSH client; UDP (HTTP/3, UDP layer 4 hosts) is forwarded without it.

- **WireGuard Interface:** created on first start with a key and the subnet `172.27.232.0/24` (CMDdy takes the
  first address, agents the next ones). **Show** lists its details (the private key stays encrypted in the
  database). **Regenerate** (type `REGENERATE`) makes a new key and can change the subnet; every installed agent
  then has to be rebuilt and installed again, and the Agents table marks them **Out of sync** until then.
- **SSH Controlled:** the agent listens on the **WireGuard UDP Port** setting (default 51820); SSH is only used to log
  in and start it. Open that UDP port in the server's firewall. The agent stops when the SSH session ends. Each
  OS/architecture is built once per CMDdy version (Go toolchain downloaded automatically) and reused; builds are kept in `build/agents/cache` in the data folder.
- **CMDdy Agent (dedicated):** **+ Add Agent** takes the connection (see [Agent connections](#agent-connections)), the
  OS and architecture, the server's hostname and the agent's port (default: the port CMDdy's own UI listens on) and builds an agent with its keys, CMDdy's interface and
  that port compiled in. The build is stored in `build/agents/agent-<id>` until the agent is deleted; backups
  leave it out, and **Rebuild** in the agent's popup makes it again from the database. Copy it to the server and
  run `sudo ./cmddy-port-agent --install` (an Administrator prompt on Windows):
  - Linux: systemd service running as the unprivileged `cmddyagent` user with `CAP_NET_BIND_SERVICE`;
    FreeBSD: rc.d service via `daemon -u cmddyagent` (allow ports below 1024 with `mac_portacl` or
    `sysctl net.inet.ip.portrange.reservedhigh=0`); macOS: launch daemon as `cmddyagent`; Windows: a service
    running as `NT AUTHORITY\LocalService` with a firewall rule.
  - On Linux, `--install` warns when the server's firewall blocks the agent's own port. The ports it opens for
    visitors are not checked.
  - Running `--install` again updates the program in place and keeps the service's port unless `--port` or
    `CMDDY_WG_PORT` is given; it asks before replacing (`-y` confirms without a terminal).
  - `--uninstall` removes the service, the program and the `cmddyagent` user. Without `--install` the agent just
    runs in the foreground. Port order: `--port`, then `CMDDY_WG_PORT`, then the compiled-in port.
  - CMDdy sets the agent's ports and checks its health over SSH inside the tunnel (the agent's SSH server only
    listens on its tunnel address). When checks fail it looks the hostname up again and reconnects. Two enabled
    agents that resolve to the same address and port: the later one is skipped, marked with an error, written to
    the audit history and notified. **Disable** closes its ports and connections at once.
- **CMDdy Agent (shared):** see [Shared agents](#shared-agents).
- **Ports to Forward:** each port has a protocol (UDP only with a WireGuard type or an agent connected with WireGuard;
  UDP rows turn red otherwise), a remote bind address and port, a local destination (`loopback:caddy_http`, `loopback:caddy_https`, a
  port your hosts use, or a custom IP and port) and, for CMDdy Agent, the agents that open it (none = all).
  **Manage** in the Agents table shows each of an agent's ports as `REMOTE 0.0.0.0:80 > CADDY:http`, whether it is
  open, and the error if it is not. **Reconnect** drops one agent's connection and connects again at once, instead of
  at the next retry (at most 10 seconds later); other agents stay connected. An agent that is connected but could not open all of its
  ports shows **Partial**.
- **Compress Agents with UPX** shrinks agent builds when `upx` is installed on the CMDdy machine.

#### Agent connections

CMDdy connects out to the agent either way, so nothing has to be opened at home. The type is chosen in **+ Add Agent**
and can't be changed later: add another agent instead.

| | WireGuard | WebSocket |
| --- | --- | --- |
| Carries | TCP and UDP | TCP only (no HTTP/3 or UDP hosts) |
| Agent port | UDP | TCP |
| Networks | Needs UDP to be let through | Looks like HTTPS: works through most firewalls, and HTTP proxies |
| Packet loss | Each visitor's connection recovers by itself | One lost packet briefly holds up every visitor |

- A WebSocket agent is logged in to over SSH inside the WebSocket, with the agent's own keys. The TLS certificate (made
  by the agent at start) is not checked, since the SSH keys already prove who the agent is.
- **Port 443** gets through most firewalls and can be a forwarded port at the same time, if what arrives there is TLS or
  HTTP: CMDdy's own connection uses the TLS server name `cmddy-agent.<hostname>`.
- **Behind a proxy:** the agent accepts WebSockets on any URL path, over HTTPS or plain HTTP. Enter the proxy's hostname
  and port, and the path it passes on in **URL Path**. Start the agent on its own port with `--port` (or `port` in a
  shared agent's config). The proxy has to pass on WebSocket upgrades and keep idle connections open for more
  than 30 seconds.
- CMDdy uses the proxy in the `HTTPS_PROXY` environment variable, if there is one, for WebSocket agents.

#### Shared agents

One agent can serve several separate CMDdy instances on one port, over WireGuard and WebSocket, and the same public ports 80 and 443. In
**+ Add Agent**, set **Agent Type** to **Shared**, then use **Download Agent** (once per server; the program has no keys
inside) and **Download Config** (`tunnel.json`). On the server:

```sh
sudo ./cmddy-port-agent --install --import tunnel.json   # first CMDdy
sudo cmddy-port-agent --import tunnel.json               # each further CMDdy; no restart needed
```

| Option | What it does |
| --- | --- |
| `--import FILE` | Adds the tunnel to the config file, or updates it if it is already there. Creates the file if needed, with the port from `tunnel.json` or `--port`. |
| `--config PATH` | The config file to use. Alone, the agent runs with it; with `--install`, its tunnels are copied to the service's config. A `tunnel.json` from CMDdy works here too. Without it, the other options use the service's config. |
| `--list`, `--remove NAME` | Show the tunnels, or remove one. |

The service's config is `/etc/cmddy-port-agent/config.json` (Linux), `/usr/local/etc/cmddy-port-agent/config.json`
(FreeBSD, macOS) or `%ProgramData%\cmddy-port-agent\config.json` (Windows). `--uninstall` deletes it. A running agent
picks up changes within a few seconds, except the port, which needs a restart. `tunnel.json` holds private keys: delete
it after importing.

- **Separate tunnels:** every CMDdy has its own keys, and its own WireGuard interface and network stack or WebSocket, on
  the agent, so several can use the same subnet and none can reach another. Set the same **Agent Port** in each CMDdy as in the config file.
- **Web traffic goes by hostname:** for ports that lead to Caddy's HTTP and HTTPS ports, the agent reads the TLS server
  name, the QUIC server name (HTTP/3) or the HTTP `Host` header, without decrypting anything, and picks the CMDdy with
  that hostname (an exact name before a wildcard). CMDdy sends the hostnames of its enabled hosts when it connects and
  after every Apply; ports and connections stay open. Unknown hostnames are refused, or go to the instance with
  **Receive Unmatched Traffic**.
- **Other ports** belong to one CMDdy at a time.
- **Conflicts:** when two instances ask for the same hostname or port, the one listed first in the config file gets it
  while it is connected. The other shows **Hostname conflict** or an error in its Agents table.
- **Limit an instance:** add `"allow_hosts": ["*.example.com"]` to its entry in the config file. Without it, a CMDdy
  can take any hostname no other instance has, so only share an agent with instances you trust.
- While a shared agent is in use, Caddy runs with `strict_sni_host on`: a browser that reuses a connection for another
  instance's hostname gets a 421 answer and opens a new one. Opening a site by IP address over HTTPS no longer works.
- **Moving CMDdy:** a full backup restored on another machine reconnects without a new import. Don't run both copies at
  once: they have the same keys and would take the tunnel from each other.

### Remote server setup

On the server with the public address, in `/etc/ssh/sshd_config`:

```text
AllowTcpForwarding yes          # or "remote"; "yes" also enables the health check
GatewayPorts clientspecified    # so forwards bound to 0.0.0.0 listen on the public address
```

Restart sshd (`sudo systemctl restart ssh` on Debian/Ubuntu, `sudo systemctl restart sshd` elsewhere), open the
forwarded ports in the server's firewall and any cloud security group, and point your DNS records at the server.
Ports below 1024 need a root login on the server, or forward a higher port and redirect it with the firewall.
When the tunnel connects, the server check tells you if anything is still missing.

#### Windows server

Windows 10/11 and Windows Server 2019 or newer with the OpenSSH Server feature work as the tunnel server. Set the
same two lines in `C:\ProgramData\ssh\sshd_config`, restart with `Restart-Service sshd` in an administrator
PowerShell, and open the ports with, for example,
`New-NetFirewallRule -DisplayName CMDdy -Direction Inbound -Protocol TCP -LocalPort 80,443 -Action Allow`.
The server check runs `netstat` under `cmd` there, and the health check uses the loopback check port, because
Windows OpenSSH doesn't forward Unix sockets. Dynamic DNS lookups through the tunnel use `curl.exe` under `cmd`
there (built into Windows 10 1803 and newer) for lookup URLs made only of letters, digits and `. _ ~ : / ? = - [ ]`;
other URLs fall back to the server's own address.

## Web UI

- The web interface certificate: CMDdy's local CA (download `ca.crt` here and trust it on your devices), or
  your own certificate and key files.
- **Sites & Routes list:** which parts of each host the list shows (notes, badges, ports, host type,
  destination, quick stats) and whether nested routes are listed under their host.

## Single sign-on

Sign in to CMDdy with **OpenID Connect** (Authentik, Keycloak, Entra ID, Google, Okta, Pocket ID…) or **SAML
2.0**, with automatic account creation, a default role, allowed groups and group-to-role mappings. Admins only.
See [Users and permissions](users-permissions.md#single-sign-on).

## History & backup

- **Configuration history:** every Apply is saved. Admins set how many are kept (default 50). Pin a snapshot
  to keep it for good: pinned snapshots don't count toward the limit and are never removed as the oldest.
  The list is paged, newest first. View the diff against the current file and restore any of them.
- **Full backup:** one zip with the database, `config.yaml`, the Caddyfile, auth and ban files, and
  certificates. Optionally with the configuration history, the GeoIP database and the Caddy builds. Caddy
  builds only run on the operating system and CPU they were made for.
- **Restore a Backup** (admins): upload a full backup and pick the parts to use. See
  [Moving to another system](#moving-to-another-system).
- **Reset to a fresh install** (admins): deletes everything in the data directory (database, history,
  certificates, Caddy builds, logs) and restarts CMDdy as a new installation with the setup guide.
  `config.yaml` is kept. Confirm with your two-factor code, or your password if you have no two-factor sign-in.

### Moving to another system

A full backup can be restored on another kind of system, such as from Debian to OPNsense:

1. Update CMDdy on both systems, then download a full backup from the old one.
2. On the new one, open **CMDdy Settings → History & Backup → Restore a Backup** and upload it (up to 4 GB).
3. Pick the parts. Each one replaces that part of the new system; the others stay as they are.
4. Review and apply the changes, then turn on tunnels, Local DNS and Dynamic DNS once the old system is off.

| Part | Good to know |
| --- | --- |
| Hosts, Routes & Access Control | Listening ports follow the new system's main ports. Paths in the old data folder are changed to the new one. Hosts that point at `localhost` or at files that don't exist here are listed afterwards. |
| Certificates & DNS Providers | Includes the certificates and ACME accounts Caddy already has, so nothing is issued again. |
| Local DNS & Dynamic DNS | The new system keeps its own Local DNS addresses and the servers added from the CMDdy page in OPNsense. |
| Caddy Builds | Only offered when the backup was made on the same operating system and CPU. Elsewhere, restore **Build Center Plugins** and build Caddy again. |
| Users & Sign-In | Off by default. Everyone except the superuser is signed out. Passkeys only work under the same web address. |
| Listening Ports | Off by default. Not offered while OPNsense sets the ports. |
| Superuser Sign-In | Off by default. Needs a `config.yaml` that CMDdy may change, which most packages don't allow. Used after a restart. |

Always left out: request history, the configuration history, the audit log, update settings, the certificate
storage folder and the other settings in `config.yaml`. Before a restore, the database and every replaced file
are copied to `restore-backups/` in the data folder (the last three are kept).

> **Warning:** A full backup contains private keys, password hashes and API secrets. Store it like a password.

## Related

- [How CMDdy is designed](architecture.md) · [CMDdy's own security](security.md)
