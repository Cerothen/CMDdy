# Monitoring and alerts

The **Monitoring & Alerts** page has the tabs **Health checks**, **Notifications**, **Statistics**,
**Request history**, **Statistics API** and **Status page**. Each host can override the global defaults on its
**Monitoring** tab.

![Monitoring & Alerts](screenshots/monitoring.png)

## Dashboard widgets

**Customize** on the dashboard adds, removes, moves and resizes widgets. The layout, each widget's settings and the
Auto-Refresh choice are saved per user in the database, so they follow the user to any browser
(`GET`/`PUT`/`DELETE /api/me/dashboard`). Layouts this browser kept before are moved there at the next sign-in.
Besides the Caddy cards there are glance widgets in several styles:

| Widget | Shows |
| --- | --- |
| **System at a glance** (on by default) | CPU, memory, fullest disk and uptime as tiles with meters |
| CPU usage, Memory, Storage | gauge, ring and per-filesystem meters |
| CPU history, Memory history, Network throughput | area and line charts over this browser session |
| Load average, Host, CMDdy process | load per core, host details, CMDdy's own memory and goroutines |
| Request outcomes, Backend health | donuts of the last 24 hours' requests and of health-checked backends |
| Top sites, Certificates | bar chart by requests, segmented valid / expiring / expired meter |
| Requests by country (map) | world map shaded by request count (red when the outcome is a blocked one); hover a country for its requests and blocked requests. The gear sets the time range (6 hours, 24 hours, 7 days, 30 days) and outcome, saved with the user's dashboard. Read from `/api/requests/countries` once an hour, or right away when its settings change |
| Requests per second, Average latency, Server time, Caddy uptime | big numbers with sparklines |
| Local DNS servers (admins) | records kept, last sync and failures per server |
| Public IP, DDNS updaters, Public IP changes (admins) | current public IPv4/IPv6, each updater's last update, recent IP changes |
| Recent notifications, Notifications (24 H) (admins) | the last notifications sent and failures, sent and failed counts for the last day |

Host statistics come from `/api/dashboard/system`; the Local DNS, Dynamic DNS and notification widgets from
`/api/dashboard/integrations` (admin only, read every 30 seconds while one is shown). CPU, memory, load, disks, network and uptime are read
on Linux; Windows has all but load and network; FreeBSD (OPNsense) has CPU, memory, load and disks; macOS has
load, total memory and disks.

## Health checks

| Check | Run by | Passes when |
| --- | --- | --- |
| **TCP Connect** (default) | CMDdy | the port accepts a connection |
| **Ping** | CMDdy | the host answers ICMP echo |
| **HTTP Active** | Caddy (`health_uri`, `health_interval`, `health_timeout`, `health_status`, `health_header Host`) | the host's path returns the expected status |
| **HTTP Passive** | Caddy (`fail_duration`, `max_fails`, `unhealthy_status`) | live requests don't fail |
| **L4 Passive** | caddy-l4 `proxy` (`fail_duration`, `max_fails`) | live connections don't fail |

Which types a host can use depends on its kind:

| Kind | Types |
| --- | --- |
| Global default | TCP Connect (default), HTTP Passive, Ping, Off |
| HTTP hosts | Inherit global, HTTP Active, HTTP Passive, TCP Connect, Ping, Off |
| Layer 4 TCP hosts | Inherit global, L4 Passive, TCP Connect, Ping, Off |
| Layer 4 UDP hosts | Off (default), L4 Passive |
| Routes of HTTP hosts | Inherit Parent (default), HTTP Active, HTTP Passive, TCP Connect, Ping, Off |

HTTP Active is set per host because it needs the host's path (`health_uri`, required); Caddy sends the host's first
domain as `Host` header. CMDdy reads HTTP results from Caddy's metrics, so a backend going down or coming back never
needs a reload, and Caddy stops sending traffic to unhealthy upstreams. L4 Passive acts inside Caddy only; CMDdy
shows no state for it. **Monitoring → Health checks → Backend health checks** holds the default type and the
default values of each type (HTTP Active: interval, timeout, expected status; HTTP Passive, also used by L4 Passive:
fail duration, max fails, unhealthy status; TCP Connect and Ping: interval, timeout, failures before down).

A host with another proxy to the same backend address gets the same check there, because Caddy keeps one health
result per address. A route that inherits its parent runs no check of its own; a route with its own check on the
host's upstreams is written with a `tcp/` dial so its result stays apart from the host's.

### Host, route and sign-in state

| State | Meaning |
| --- | --- |
| **Up** | the host's backend, its routes' backends and its sign-in server are up |
| **Partial outage** | only a route's backend is down (the rest of the site works) |
| **Sign-in down** | the host's forward-auth server is down, so nobody can sign in |
| **Down** | the host's own backend is down (a full outage, recorded as downtime) |

A route can have its own check or inherit its parent's (no second check). These states show on the
dashboard, the site cards, the status page and in the API (`overall`, `routes`, `auth_state` in `/api/health`).

### Backend down page

Visitors get a clean **503** page instead of a proxy error. For HTTP checks Caddy shows it from its own error
handling as soon as no upstream is healthy (or the backend doesn't answer). For TCP and ping checks it is shown
after a configurable time; CMDdy switches it by writing a file the Caddyfile checks, so no reload is needed.

The page's settings are on the **Down page and reload** card. When a page must be shown but the running
configuration doesn't contain its switch yet, **Reload Caddy automatically when a down page needs it** decides:

| Mode | What happens |
| --- | --- |
| `temp_caddyfile` (default) | Caddy reloads the running Caddyfile with only the page switch added; other unapplied changes stay unapplied until you apply |
| `clean_only` | a full apply, only when no other host has unapplied changes |
| `apply_all` (danger) | a full apply, including every other unapplied change |
| `disabled` | no automatic reload |

## Maintenance mode

Per host: a **503** page with `Retry-After` and your message. It can be scheduled to start and end, and **bypass
addresses** (for example your own IP or `private_ranges`) still reach the site. Backend-down alerts are muted
while maintenance is on. Every web host's Caddyfile already holds the page, so switching maintenance on or off
needs no reload. Maintenance answers are expected, so they are not counted as errors: request history files
them under the **Maintenance page** outcome and host statistics count them with down-page requests.

## Notifications

Notifications are sent through **channels**. Each channel uses one provider from the
[notify](https://github.com/nikoksr/notify) library, or a raw HTTP request, and has its own settings.
The **Channels** table lists them with their events, status and last delivery; select rows for bulk actions
(Edit When to Notify, Enable, Disable, Delete).

**+ Add Provider** opens a dialog with four tabs:

- **Connection:** pick the provider. Only its fields are shown. Providers: Webhook (JSON), Raw HTTP Request,
  ntfy, Discord (webhook or bot), Slack, Telegram, Microsoft Teams, Mattermost, Rocket.Chat, Matrix, DingTalk,
  Lark / Feishu, LINE, Viber, Pushover, Pushbullet (push and SMS), Bark, Web Push, Email (SMTP), Mailgun,
  Mailtrap, SendGrid, Amazon SES, Amazon SNS, Twilio, Plivo, TextMagic, PagerDuty, Reddit, X (Twitter) and
  Syslog (not on Windows). **Send test** checks the settings before you save. Secrets are stored encrypted.
- **When to Notify:** the events the channel receives, in titled sections that keep each group's thresholds
  beside its events: **Hosts and Backends** (backend and sign-in server down or up, server-error spikes with the
  5xx spike count and share, maintenance), **Certificates** (expiry, with the warning days), **Bans** (new bans,
  and how long they are collected into one message), **Caddy and Configuration** (Caddy crashes, failed
  applies, the Caddyfile changed outside CMDdy, CMDdy updates), **Network and SSH Tunnel** (SSH tunnel, failed
  Local DNS syncs, public IP changes, failed DDNS updates), **Server Resources** (high CPU or memory use, a
  nearly full disk, with the system thresholds) and **Delivery** (the repeat window). CPU and memory use (90% by default) must stay high for
  **High Use Lasting** (5 minutes) before a message is sent; a disk warns once it is **Storage Nearly Full**
  (90%). The server is checked every minute, and a second message follows when use is back to normal.
- **Notes & Colour:** free notes and a colour tag for the table.
- **History:** what was sent to this channel and whether it failed.

The **Raw HTTP Request** provider sends any method, headers and body to a URL. Write `{title}`, `{message}`,
`{kind}`, `{time}` (RFC 3339, UTC) or `{source}` where a value goes: they are escaped as JSON string content
when the content type is JSON, and URL-encoded in the URL.

**Notification History** sets how long sent notifications are kept (default 30 days); **Recently Sent**
lists them for every channel. Channels from before this version were moved over with the global events and
thresholds they had.

## Statistics

Per-host requests, error rate, bandwidth, response time, uptime and outages, kept for the last hour, 24 hours,
3 months and 2 years. Older data is condensed automatically.

## Request history

Every request with host, client IP, country (and province, with a
[City database](threat-blocking.md#geoip-country-filters)), method, path, status, size, time, upstream, signed-in user and
outcome (permitted, or blocked and by what). Blocked requests also record how they were rejected, for example
`fail2ban · connection closed` or `access list default · 403 Forbidden`; a closed connection is shown as a block,
not a server error. Search it, chart it, and export CSV or JSONL. It is kept in its own database with a retention
period you choose. Hosts and routes can choose what they record.

**All | Public | LAN** at the top limits everything on the page to requests from the internet or from private and
loopback addresses. It works on past requests too.

The summary above the list shows the top 5 outcomes, hosts, client IPs, paths, statuses, countries and users.
Click one to filter on it, or click &#9776; beside a list's title to pick one or more of its top 100. Countries are
shown by code and name (`CA - Canada`); the Country filter is a searchable list, or takes several from that button. When the
chosen country has provinces, a **Province** filter appears beside it (with **Unknown** for requests without one), and the
arrow beside a country in the &#9776; list shows its provinces. The
Status, Client IP, Path, User and Hostname filters take comma-separated lists: a request matches any entry.

Click &#127760; beside **Countries** for a world map of the requests that match the current filters. Countries
are shaded from light to the theme's accent colour by request count (log scale); hover one to see its requests
and how many were blocked, and click it to filter on that country. A note above the map lists the filters it
reflects; when the Outcome filter includes a blocked outcome, the map is shaded red instead. Requests from addresses with no known
country (private ranges, or no GeoIP database) are counted below the map instead.

Zoom the map by scrolling, pinching or with its **+** and **−** buttons, drag to move it, and use &#8634; to see the whole
world again. Zoomed in, a country with recorded provinces splits into them once they are large enough on screen, so
Canada does so sooner than Germany. The dashboard's country map widget works the same, but there a plain scroll moves the
page: hold Ctrl to zoom.

Click a request for its details and the rules that blocked it or let it through. **Ban status** shows the fail2ban bans and
CrowdSec decisions on the client's address, and the buttons below act on it:

- **Same host** and **Same client IP** filter the list.
- **Add exemption** puts the address on the fail2ban or CrowdSec whitelist, for every host or only this one. A fail2ban
  exemption also lifts the address's bans there. Apply to use the new whitelist.
- **Unban** lifts the bans and removes the CrowdSec decisions. A ban on a whole range is only lifted after you confirm it.
- **Ban IP** or **Extend ban** uses the ban length of the fail2ban settings.

![Request history](screenshots/request-history.png)

## Logs

The **Logs** page has three tabs:

- **Audit Log**: who changed what, sign-ins, key and Caddyfile exports (the old Audit Log page; `#/audit` still opens it).
- **Caddy Logs**: the last 5,000 lines from Caddy and the supervisor, live.
- **Tunnel Logs**: the SSH tunnel's own messages and the SSH client's output, live.

Caddy and tunnel logs share the same view: filter by lowest level, type or text (`/regex/` works), pause
**Live**, and **Download** what is shown. Set **Type** to **Access log (requests)** to see only requests.

### Log files

The Logs page reads from memory. To keep logs on disk, choose a format for each one:

| File in the data folder | Contents | Setting |
| --- | --- | --- |
| `logs/caddy/caddy.log` | Caddy's messages: startup, reloads, certificates, errors, and CMDdy's supervisor | Settings › Caddy › **Caddy Log File** |
| `logs/caddy/access.log` | HTTP requests only | Settings › Caddy › **Access Log File** |
| `logs/cmddy/cmddy.log` | CMDdy's own messages | Settings › Caddy › **CMDdy Log File** |
| `logs/cmddy/tunnel.log` | Tunnel messages | Proxy Settings › Tunnels › **Tunnel Log File** |

- **Off** (the default) writes no file. The Windows service writes `cmddy.log` as **Standard** unless you choose
  otherwise, because it has no other log.
- **Standard** is one readable line per message or request.
- **JSON** is one JSON object per line. Caddy's lines are written exactly as Caddy produced them, which is what log
  readers such as [CrowdSec](threat-blocking.md#let-crowdsec-read-the-access-log) expect. CMDdy's, the
  supervisor's and the tunnel's messages have the fields `level`, `ts`, `logger` and `msg`.

A file is rotated when it reaches 20 MB: it is renamed with the time (`access-2026-12-28T13-00-00.000.log`) and
compressed to `.gz`. The last 5 rotated files are kept, for up to 30 days. Changing between Standard and JSON also
starts a new file. Files are readable only by CMDdy's account (and root), and are not part of backups.

On Linux and OPNsense, CMDdy's own messages also go to the system service log (the journal or
`/var/log/cmddy/cmddy.log`). Set `central_logs: true` in [config.yaml](configuration.md#configyaml) to keep them in
`logs/cmddy/cmddy.log` instead, so every log is in one place.

**Upgrading:** earlier versions wrote `logs/caddy.log`, `tunnel/tunnel.log` and, for the Windows service,
`cmddy.log` in the data folder. They are no longer written and can be deleted. If they were on, the new files start
as Standard.

## Statistics API

Statistics are part of the CMDdy API at `/api/stats` (and `/api/stats/metrics` in **Prometheus** text
format). Personal API tokens with the Dashboard scope can read them. For Home Assistant, Grafana, Homepage or
scripts you can also turn on a global read-only key with an IP allow list: it only reads the statistics groups
you choose and is refused by every other API endpoint.

## Status page

A public page with the services you choose, under public names, shown as operational, degraded, outage or
maintenance, with uptime. In Monitoring > Status page choose whether hosts are included by default (all or
none). Each host overrides that, and sets its public name and description, in the host editor's Monitoring
tab under **Status page**, or from the host list on the Status page (public name, description, shown or not).
Caddy serves it as static files, so nothing of CMDdy is exposed to the internet.

Enabling the status page adds a **status host** to Sites & Routes. Give it a hostname there and apply: it
serves the page and can use access control, threat blocking and monitoring like any host. **Edit Status
Host** on the Status page opens it. Disabling the page disables the host, and disabling or deleting the host
disables the page.

The Status page tab is split into **Publishing**, **Content**, **Appearance** and **Services shown**. Content adds
an optional footer and the last-updated line; Appearance sets the theme (dark, light or the visitor's system),
an accent colour, a logo, how often an open page reloads itself, and custom CSS. **Preview** (top right) shows the
page with the unsaved settings and live data.

## Related

- [Sites and hosts](sites-and-hosts.md) · [Troubleshooting](troubleshooting.md)
