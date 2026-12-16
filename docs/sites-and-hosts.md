# Sites and hosts

A **host** is one site (or one Layer 4 service). Each host becomes one block in the generated Caddyfile. You
manage hosts on **Sites & Routes**.

![Sites & Routes](screenshots/sites.png)

## Host types

| Type | What Caddy does | Generated directives |
| --- | --- | --- |
| **Reverse proxy** | Forwards requests to one or more backends (upstreams) | `reverse_proxy` |
| **Static site** | Serves files from a folder, optionally with a directory listing | `root`, `file_server` |
| **Redirect** | Sends every visitor to another URL with the status code you pick (301, 302, 303, 307 or 308); `https://example.com{uri}` keeps the path and query | `redir` |
| **Custom** | Uses Caddyfile lines you write | your own lines, checked to stay inside the block |
| **Layer 4** | Proxies raw TCP or UDP connections (needs the caddy-l4 plugin) | `layer4` app, see [Layer 4 hosts](layer4.md) |

> **Note:** The **Layer 4** option is greyed out with a **Needs caddy-l4** badge if the running Caddy was built
> without that plugin. See [Build Center](build-center.md).

## The host editor

The editor uses the same categories as the app pages, so a host's setting is found under the same name as the
global one:

| Tab | What it holds |
| --- | --- |
| **General** | Name, enabled, type, hostnames, Listeners, Load balancer (upstreams), type options, proxy options |
| **Routes** | Path routes inside this host ([Routes](routes.md)) |
| **Certificates & TLS** | Certificate source, TLS versions, Force HTTPS, HSTS ([Certificates and TLS](certificates-tls.md)) |
| **Access Control** | LAN only, IP lists, access lists, basic auth, forward auth, caddy-security, rate limits ([Access control](access-control.md)) |
| **Threat Blocking** | fail2ban, CrowdSec, web firewall and GeoIP ([Threat blocking](threat-blocking.md)); the "why was this blocked" tester is on the Dashboard, Threat Blocking overview and Request history |
| **Monitoring** | Health check, down page, maintenance, request history, statistics API ([Monitoring](monitoring.md)) |
| **Notes & Tags** | Colour, notes, security tags |
| **Advanced (Code)** | Your own Caddyfile lines, and "Show where each line comes from" |

Every option sits in a titled section. A section whose plugin is missing says so in its title, and its options
are disabled. Options that are already switched on stay editable so that you can turn them off.

![Host editor](screenshots/host-editor.png)

### Hostnames

One hostname per line, for example `app.example.com` or `*.example.com`. Spaces are not allowed. Leave the
list empty only for hosts that listen on a port without a name (for example `:8080`).

### Listeners

The ports Caddy listens on for this host. Each row has a scheme (HTTP or HTTPS), a port (1–65535), an on/off
switch and a note of up to 128 characters. With no rows the host uses the main ports from
**Settings → Caddy → Listening ports** (80 and 443 by default).

### Load balancer and upstreams

Each upstream row has a scheme (`http` or `https`), a host (name or IP address, no spaces), a port and a note.
Several rows are load balanced. Options:

| Option | Meaning |
| --- | --- |
| **Policy** | `round_robin`, `least_conn`, `first` (failover), `random`, `ip_hash`, `client_ip_hash`, `uri_hash`, `header`, `cookie`, `query`, `random_choose`, `weighted_round_robin` |
| **Retries / try duration** | How long and how often Caddy tries another upstream when one fails |
| **Passive health** | Mark an upstream down after a number of failures for a time (`max_fails`, `fail_duration`) |

**Test upstreams** checks that the addresses you typed answer before you save.

### Proxy options

Each forwarding header is a separate switch (Host, X-Real-IP, X-Forwarded-For, -Proto, -Host, -Port, -Prefix,
Forwarded). You can also add request headers (`header_up`) and response headers (`header_down`), turn on
WebSocket/streaming support, skip upstream TLS verification for backends with self-signed certificates (on by
default for new hosts; it only matters for `https` upstreams), and keep long connections open through a reload.

## Unknown hostnames

**Proxy Settings → Error pages** decides what a request for a name you have not configured gets: Caddy's
default, a 404, a redirect, no response at all, or your own HTML page.

## Pending changes and Apply

Saving a host does not change the running Caddy. The host is marked **Pending** until you press **Apply**.
Apply shows:

- which hosts changed;
- a line-by-line diff of the Caddyfile, with the changed words of an edited line highlighted;
- whether Caddy accepts the file;
- any plugins the configuration needs that the running Caddy lacks.

If Caddy rejects the new file, the previous configuration keeps running. See
[What happens when you press Apply](architecture.md#what-happens-when-you-press-apply).

## Finding hosts

- Badges mark what sets a host apart. HTTPS hosts usually force HTTPS and send HSTS, so only the exceptions get
  a **Not Force HTTPS** or **Not HSTS** badge. With notes hidden (CMDdy Settings > Web UI), a host or route with
  notes gets a **Notes** badge that shows them on hover.
- Filter by text, by **Features**, and by backend status: **Up**, **Down** (including a partial outage or a
  sign-in server that is down) or **Not Monitored** (no health check).

## Ordering, bulk actions and export

- Hosts are written in list order. Drag cards or use the arrows to reorder them.
- Select several hosts to enable, disable, tag, change health checks, export or delete them together.
- **⋯ → Export full Caddyfile** downloads the complete generated file, with blocks shared by several hosts as
  snippets; **⋯ → Export full Caddyfile without snippets** writes every snippet out in each site block instead
  ([Using the Caddyfile without CMDdy](standalone-caddyfile.md)).
- A single host can be exported as Caddyfile text (everything written out in its own block, no snippets) or as a
  portable `.host.json` that another CMDdy can import.

## Related

- [Routes](routes.md) · [Templates](templates.md) · [Configuration examples](examples.md)
