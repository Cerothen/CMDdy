# Monitoring and alerts

The **Monitoring & Alerts** page has the tabs **Health checks**, **Notifications**, **Statistics**,
**Request history**, **Statistics API** and **Status page**. Each host can override the global defaults on its
**Monitoring** tab.

![Monitoring & Alerts](screenshots/monitoring.png)

## Dashboard widgets

**Customize** on the dashboard adds, removes, moves and resizes widgets (saved per user in the browser).
Besides the Caddy cards there are glance widgets in several styles:

| Widget | Shows |
| --- | --- |
| **System at a glance** (on by default) | CPU, memory, fullest disk and uptime as tiles with meters |
| CPU usage, Memory, Storage | gauge, ring and per-filesystem meters |
| CPU history, Memory history, Network throughput | area and line charts over this browser session |
| Load average, Host, CMDdy process | load per core, host details, CMDdy's own memory and goroutines |
| Request outcomes, Backend health | donuts of the last 24 hours' requests and of health-checked backends |
| Top sites, Certificates | bar chart by requests, segmented valid / expiring / expired meter |
| Requests per second, Average latency, Server time, Caddy uptime | big numbers with sparklines |

Host statistics come from `/api/dashboard/system`. CPU, memory, load, disks, network and uptime are read
on Linux; Windows has all but load and network; FreeBSD (OPNsense) has CPU, memory, load and disks; macOS has
load, total memory and disks.

## Health checks

Each backend is checked on a schedule:

| Check | Passes when |
| --- | --- |
| **TCP** | the port accepts a connection |
| **Ping** | the host answers ICMP echo |
| **HTTP(S)** | the URL returns the expected status, and optionally contains expected text |

**HTTP(S) checks are run by Caddy itself** (`health_uri` and the other `health_*` options of `reverse_proxy`).
CMDdy reads each upstream's result from Caddy's metrics, so a backend going down or coming back never needs a
reload. With several upstreams Caddy stops sending traffic to the unhealthy ones. **TCP** and **ping** checks,
which Caddy can't do, and Layer 4 hosts are checked by CMDdy. Results feed the dashboard, per-host uptime and
notifications. Response times for Caddy-checked hosts come from the timings of real requests.

The global default is an **HTTP(S)** check (run by Caddy) for HTTP hosts. Layer 4 hosts that follow the
default get a **TCP** check when they use the TCP transport and **no check** when they use UDP. A host's own
check type always wins.

Every proxy to the same backend address gets the same check, because Caddy keeps one health result per
address.

### Host, route and sign-in state

| State | Meaning |
| --- | --- |
| **Up** | the host's backend, its routes' backends and its sign-in server are up |
| **Partial outage** | only a route's backend is down (the rest of the site works) |
| **Sign-in down** | the host's forward-auth server is down, so nobody can sign in |
| **Down** | the host's own backend is down (a full outage, recorded as downtime) |

A route can have its own check, or follow the host's check applied to the route's upstreams. A route on the same
upstreams as the host is covered by the host's check and is not checked twice. These states show on the
dashboard, the site cards, the status page and in the API (`overall`, `routes`, `auth_state` in `/api/health`).

### Backend down page

Visitors get a clean **503** page instead of a proxy error. For HTTP checks Caddy shows it from its own error
handling as soon as no upstream is healthy (or the backend doesn't answer). For TCP and ping checks it is shown
after a configurable time; CMDdy switches it by writing a file the Caddyfile checks, so no reload is needed.

## Maintenance mode

Per host: a **503** page with `Retry-After` and your message. It can be scheduled to start and end, and **bypass
addresses** (for example your own IP or `private_ranges`) still reach the site. Backend-down alerts are muted
while maintenance is on.

## Notifications

Channels: **webhook** (JSON), **ntfy**, **Discord** and **email** (SMTP). Events include backend down or up,
sign-in server down or up, certificate expiry, new bans, Caddy crashes, failed applies, the Caddyfile changed
outside CMDdy, server-error spikes, maintenance start and end, and SSH tunnel drops.

## Statistics

Per-host requests, error rate, bandwidth, response time, uptime and outages, kept for the last hour, 24 hours,
3 months and 2 years. Older data is condensed automatically.

## Request history

Every request with host, client IP, country, method, path, status, size, time, upstream, signed-in user and
outcome (permitted, or blocked and by what). Search it, chart it, and export CSV or JSONL. It is kept in its own
database with a retention period you choose. Hosts can opt out.

![Request history](screenshots/request-history.png)

## Statistics API

Statistics are part of the CMDdy API at `/api/stats` (and `/api/stats/metrics` in **Prometheus** text
format). Personal API tokens with the Dashboard scope can read them. For Home Assistant, Grafana, Homepage or
scripts you can also turn on a global read-only key with an IP allow list: it only reads the statistics groups
you choose and is refused by every other API endpoint.

## Status page

A public page with the services you choose, under public names, shown as operational, degraded, outage or
maintenance, with uptime. In Monitoring > Status page choose whether hosts are included by default (all or
none). Each host overrides that, and sets its public name and description, in the host editor's Monitoring
tab under **Status page**. Caddy serves it as static files, so nothing of CMDdy is exposed to the internet.

## Related

- [Sites and hosts](sites-and-hosts.md) · [Troubleshooting](troubleshooting.md)
