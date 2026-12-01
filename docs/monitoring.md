# Monitoring and alerts

The **Monitoring & Alerts** page has the tabs **Health checks**, **Notifications**, **Statistics**,
**Request history**, **Statistics API** and **Status page**. Each host can override the global defaults on its
**Monitoring** tab.

![Monitoring & Alerts](screenshots/monitoring.png)

## Health checks

CMDdy checks each backend on a schedule:

| Check | Passes when |
| --- | --- |
| **TCP** | the port accepts a connection |
| **Ping** | the host answers ICMP echo |
| **HTTP(S)** | the URL returns the expected status, and optionally contains expected text |

Health checks are done by CMDdy, not Caddy, so they also work for hosts behind load balancing and for Layer 4
hosts. Results feed the dashboard, per-host uptime and notifications.

### Backend down page

After a backend has been down for a configurable time, visitors get a clean **503** page instead of a proxy
error. CMDdy switches it on and off by writing a file the Caddyfile checks, so no reload is needed.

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
