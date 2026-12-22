# Dynamic DNS

**DNS > Dynamic DNS** (administrators only) finds CMDdy's public IP address and keeps DNS records at
your DNS host pointing at it. The tab has two tables: **IP Lookup Providers** (how the public IP is found) and
**DDNS Updaters** (which records are kept up to date, and where).

![Dynamic DNS](screenshots/dynamic-dns.png)

## Public IP and schedule

The **Public IP** card shows the current IPv4 and IPv6 addresses, with **Check IP now** and **Update all now**.

- **Check interval** (default 5 minutes): how often the public IP is looked up. Records are sent only when the IP
  changed, or when the last update failed (retried after 1, 2, 4... minutes, at most an hour apart).
- **Re-send every (hours)** (default 6): send every record again, in case it was changed at the DNS host. 0 = never.
- **Cross-Check:** two lookups must return the same IP before records are updated.
- **Keep IP history (days)** (default 90): the **Recent IP Changes** card lists every change.

## IP lookup providers

Lookups are tried top to bottom (**Move Up** / **Move Down**) for each IP version; the first good answer wins.
CMDdy comes with ipify, icanhazip and Cloudflare's trace page (IPv6 ones start disabled), plus **SSH Tunnel End**.

- **SSH Tunnel End:** while the [SSH tunnel](settings.md#tunnels) is enabled these lookups go first, because the
  tunnel's server is the assumed public entry point. The server fetches the URL itself with the first tool it has:
  `curl`, `wget`, `python3`, `python2` or `python`. Without any of them, the server's own address (the tunnel host,
  resolved when it is a name) is used. They are skipped while the tunnel is disabled.
- **Web Request** (custom): any URL, GET or POST, with headers (stored encrypted) and a body.
- **Read IP with:**
  - *Auto*: an answer that is only an IP, a JSON field named `ip`, `query` or `address`, or else the first IP of
    the right version in the text.
  - *Regex*: the first capture group (or the whole match) must be the IP, e.g. `ip=(\S+)`.
  - *JSON path*: dotted path with numbers for list items, e.g. `data.ip` or `results.0.address`.
- **Allow internal IPs** (off by default): when off, private, loopback, link-local and carrier-grade NAT
  (100.64.0.0/10) answers are refused, and the URL may not point at such an address. Turn it on to read the WAN
  address from a router's status page, or on a lab network.
- **Test lookup** shows the IP found and the raw answer, so a pattern or path can be tuned before saving.

## DDNS updaters

Each updater keeps a list of full host names up to date: **IPv4 records** (A) and **IPv6 records** (AAAA).
Pick them from your hosts' hostnames and your wildcard certificates (`*.example.com`) in a searchable list, or type any other host name (wildcards allowed) and
press Enter or **+ Add**.
CMDdy only writes those records and never deletes any; deleting an updater leaves its records at the DNS host.

| Method | Credentials | Notes |
| --- | --- | --- |
| DNS host API | A DNS-01 provider from **Certificates**, or entered here | Cloudflare, deSEC, DigitalOcean, DuckDNS, dynv6, Gandi, Hetzner, Namecheap, OVHcloud, Porkbun, PowerDNS, AWS Route 53, RFC 2136. Needs the **Zone** (e.g. `example.com`) and a **TTL**. Uses the [libdns](https://github.com/libdns) libraries. |
| DynDNS2 | Username and password | The `/nic/update` protocol: No-IP (default server), Dynu and many others. |
| Custom URL | URL, method, headers, body | `{ip}`, `{ip4}`, `{ip6}`, `{hostname}` and `{type}` are filled in. With `{hostname}` or `{type}`, the URL is called once per record. |

**IP lookup** picks one lookup for an updater instead of the lookups in order. **Preview** lists the records an
updater would set with the current IP.

## Notifications

Two events under Monitoring & Alerts > Notifications (new channels receive both):

- **IP Changed:** the public IP changed, with the updaters that were updated or failed.
- **DDNS Failed:** an updater could not update its records.

## API

`GET /api/ddns`, `PUT /api/ddns/settings`, `POST /api/ddns/lookups`, `PUT|DELETE /api/ddns/lookups/{id}`,
`POST /api/ddns/lookups/order`, `POST /api/ddns/lookups/test`, `POST /api/ddns/updaters`,
`PUT|DELETE /api/ddns/updaters/{id}`, `POST /api/ddns/updaters/preview`, `POST /api/ddns/check` and
`POST /api/ddns/update` (`{id}` for one updater). See `/api/openapi.json`.
