# Access control

Access control decides **who may reach a site**. It is set globally on the **Access Control** page (reusable
providers, groups, lists and zones) and applied per host or per route on the editor's **Access Control** tab.

The Access Control page has the tabs **Forward Auth**, **Basic Auth**, **IP Access Lists**, **caddy-security**
and **Rate Limits**. **Help** at the end of the tab bar opens the section about the tab you are on. A tab whose plugin is missing shows a marker, and its section title carries a
**Needs …** badge.

## Order of evaluation

Inside a host block, CMDdy writes access rules **before** any handler, ordered by how hard they block:
rules that close the connection (**abort**) first, then rules that answer **403/404**, then **rate limits
(429)**. So a GeoIP filter set to abort runs before an access list that answers 403. Within each group the
order is fail2ban, CrowdSec, GeoIP, LAN only, client IP rules, IP access list, then the web application
firewall (it inspects the whole request, so it runs after the cheaper address checks). The maintenance and
down pages and sign-in (basic auth, forward auth or caddy-security) come next; routes and the main handler
come after. A route with its own access control keeps the same order. A request that fails an earlier rule never reaches a later one. Open
**Advanced (Code) → Show where each line comes from** on a host to see the exact order for that host.

## LAN only

The simplest rule: only private addresses (`private_ranges`: 10/8, 172.16/12, 192.168/16, 127/8, fc00::/7,
::1) may connect. Everyone else gets 403. Use it for admin panels you only use at home.

> **Note:** With the [SSH tunnel](settings.md#tunnels) the real visitor address is passed to Caddy with the
> PROXY protocol, so LAN only still works correctly.

## IP rules on a host

**Allow** or **block** a list of addresses and CIDR ranges directly on the host, or point to a list file (one
entry per line). Spaces inside an address are rejected as you type.

## IP access lists

Named, reusable lists of ordered **allow** and **deny** rules. The first matching rule wins; a default action
handles everything else. Rule types:

| Type | Example |
| --- | --- |
| IP or CIDR | `203.0.113.7`, `198.51.100.0/24`, `2001:db8::/32` |
| LAN | all private ranges |
| List file | a file with one address per line |
| Downloaded list (URL) | one or more URLs of public IP lists; ten blocklists can be picked from a menu |
| Hostname | `home.example.net` (resolved continuously; needs the caddy-remote-host plugin) |

Attach a list to any number of hosts or routes. Changing the list changes every host that uses it.

### Downloaded lists

A **Downloaded list** rule takes one or more `http://` or `https://` URLs of IP lists. CMDdy
downloads each list when you save, keeps a copy in `data/blocklists`, and downloads it again at the rule's
interval (every 24 hours unless you pick another). Comments and anything that is not an IP address or CIDR range are ignored, and lists up to 64 MB are accepted.

A refresh only replaces the copy in use when the download works and contains addresses: if the server is down
or returns an empty or broken page, the previous copy stays active and the list shows **last refresh failed**.
When a refreshed list changes, Caddy is reloaded within a minute, like for list files. **Refresh lists** on the
IP access lists page downloads them straight away.

> **Warning:** Some public lists contain the private address ranges (FireHOL level 1 does), so denying them can
> lock out your own network. Put an **Allow LAN / private ranges** rule above the list. If there is none, CMDdy
> offers to add it when you save. VPN ranges such as Tailscale's `100.64.0.0/10` are not part of the LAN rule:
> allow those with an extra IP rule.

**+ Add a suggested blocklist** adds the URL of one of these lists to the rule, sets the rule to **Deny** and picks
a refresh interval:

| List | Holds | Refresh |
| --- | --- | --- |
| [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1) | the worst networks, few false positives | 24 h |
| [FireHOL level 2](https://iplists.firehol.org/?ipset=firehol_level2) | attacks of the last 48 hours | 12 h |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | hijacked networks and networks run by criminals | 24 h |
| [blocklist.de](https://www.blocklist.de/) | reported attackers | 12 h |
| [NetAPI](https://netapi.com/compromised-ips/) | attackers seen by its honeypots in the last 48 hours | 6 h |
| [CINS Army](https://cinsscore.com/) | addresses with a bad reputation | 12 h |
| [Emerging Threats](https://rules.emergingthreats.net/) | compromised hosts | 24 h |
| [GreenSnow](https://greensnow.co/) | scans and password guessing | 12 h |
| [IPsum level 3](https://github.com/stamparm/ipsum) | addresses on three or more blocklists | 24 h |
| [Tor exit nodes](https://check.torproject.org/) | every Tor exit, so all Tor visitors | 6 h |

The lists belong to their publishers and have their own terms; CMDdy only knows their addresses, and your
installation downloads them. Start with one or two: the lists overlap, and each can hold tens of thousands of
addresses.

A list with **List file** or **Downloaded list** rules is written into the configuration once, as a Caddy
[named route](https://caddyserver.com/docs/caddyfile/concepts#named-routes) that every host using it shares, so a
big list costs memory once instead of once per host. Caddy builds too old for named routes get a snippet instead.

## Basic auth

**Basic auth groups** hold users and bcrypt password hashes. Users are stored inline, or in a `.basicauth` file
in the data folder that you can edit in the browser. Assign a group to a host or a route.

> **Warning:** Basic auth sends the password with every request. Only use it over HTTPS (CMDdy does so by
> default), and prefer a sign-in provider for anything important.

## Forward auth (sign-in providers)

Forward auth asks another service whether a request is allowed. Presets are included for **Authentik**,
**Authelia**, **VoidAuth**, **Tinyauth** and **oauth2-proxy**; OIDC providers such as Keycloak, Kanidm, Zitadel
and Pocket ID work through oauth2-proxy.

- **Pass-through paths** skip sign-in (for example `/api/*` for an app with its own tokens).
- Every host that uses a provider signs in through one **internal proxy** of that provider, which listens on a
  Unix socket in the data folder (a loopback port from 47800 on Windows). Caddy health-checks the provider there,
  using its **health check path** (preset defaults: Authelia `/api/health`, Authentik `/-/health/live/`,
  oauth2-proxy `/ping`, Tinyauth `/api/healthz`); without a path a failed sign-in marks it down for 30 seconds.
- While the provider is down, protected hosts show a "sign-in unavailable" page (503), and the host shows
  **Sign-in down** instead of a backend outage. The page is served by Caddy's error handling, so no reload is
  needed.

**Official documentation:** Caddy's [`forward_auth`](https://caddyserver.com/docs/caddyfile/directives/forward_auth)
directive, and your provider's own guide for Caddy: [Authelia](https://www.authelia.com/integration/proxies/caddy/),
[Authentik](https://docs.goauthentik.io/), [oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) or
[Tinyauth](https://tinyauth.app/).

## caddy-security

The [caddy-security](https://github.com/greenpau/caddy-security) plugin provides a **sign-in portal** with local
accounts and OAuth/OIDC providers (Google, GitHub, GitLab, Microsoft Entra ID, Okta, Discord, AWS Cognito,
Nextcloud, generic OIDC and more) and **authorization policies** you attach to hosts.

Without the plugin, **+ Add portal** and **+ Add policy** are disabled. A host that is set to use a policy
**fails closed** (403) if the plugin is missing, so it is never left open by accident.

Like the status page, every portal gets a linked **Sign-in portal** host on **Sites & Routes**. It serves the
portal's sign-in page, and it can be switched off or given TLS, access, monitoring and request history settings
like any other host. Changing its first hostname changes the portal's hostname (and the other way round).
It can't be deleted or duplicated there; removing the portal removes the host. If another host already uses
the portal's hostname, no linked host is made: add `authenticate with cmddy_portal_<id>` to that host instead.

After signing in, visitors go back to the page they came from. This works for every hostname that uses one of the
portal's policies, on the host or on a route, as long as the portal's cookie reaches it:

- **Cookie Domain** blank: CMDdy uses the narrowest domain the portal and its protected hosts have in common, for
  example `example.com` for `auth.example.com` and `app.example.com`. The **Sign-In Portals** table shows it as
  **Automatic**. Every hostname under that domain receives the sign-in cookie.
- **Cookie Domain** set: only hosts on that domain or below it can use the portal, and the portal must be on it too.
- Browsers don't share cookies between unrelated domains, so a host on another domain needs its own portal. The
  **Sign-In Portals** card lists hosts the cookie doesn't reach.

**Official documentation:** [AuthCrunch / caddy-security documentation](https://docs.authcrunch.com/)
(portals, identity stores, OAuth/OIDC providers and authorization policies) and the
[caddy-security repository](https://github.com/greenpau/caddy-security).

## Rate limits

Rate limits (the [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit) plugin) answer `429 Too Many
Requests` when a client sends too much. **Zones** are defined globally, keyed by client IP, hostname, a header
or the path, with a number of events per window. A host or route can use the global zones, its own limit, or
both.

**Official documentation:** [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit) (zones, keys, windows
and distributed rate limiting).

## "Why was this blocked?"

A tester on the Dashboard (widget, by hostname), the Threat Blocking page's **Overview** tab and the
**Request history** detail popup. Enter an IP, path, method and country and
CMDdy walks the host's rules in the order Caddy runs them: the blocking rules as described under
[Order of evaluation](#order-of-evaluation), then maintenance and down pages, sign-in (the route's own rules when it
overrides the host), the route, backend health and finally the backend's own answer.

- The firewall step reads the Coraza events Caddy already logged (rule ids, score); CMDdy doesn't run the
  Core Rule Set itself.
- From Request history it explains the recorded request: its status code (429 rate limit, 401/403 sign-in,
  502-504 with the backend's health at that time, or the backend's own status) against the **current**
  settings, ban lists and GeoIP database. Nothing extra is stored per request. When a blocked request
  passes under today's settings, a notice says the configuration may have changed since.

## Related

- [Threat blocking](threat-blocking.md) · [Caddy security practices](caddy-security-practices.md) ·
  [Configuration examples](examples.md#a-lan-only-admin-panel)
