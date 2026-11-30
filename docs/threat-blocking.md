# Threat blocking

Threat blocking stops **known-bad clients and attacks**. The **Threat Blocking** page has the tabs
**Overview**, **fail2ban**, **CrowdSec**, **Web firewall** and **GeoIP**. Each feature needs a Caddy plugin; a
tab whose plugin is missing shows a marker, and its sections are disabled with a **Needs …** badge in the title.

![Threat Blocking](screenshots/threat-blocking.png)

| Feature | Plugin | Works on |
| --- | --- | --- |
| fail2ban | [caddy-fail2ban](https://github.com/Javex/caddy-fail2ban) | HTTP hosts and routes |
| CrowdSec | [caddy-crowdsec-bouncer](https://github.com/hslatman/caddy-crowdsec-bouncer) (`http`, `layer4`) | HTTP and Layer 4 hosts |
| Web firewall | [coraza-caddy](https://github.com/corazawaf/coraza-caddy) | HTTP hosts and routes |
| GeoIP | [caddy-maxmind-geolocation](https://github.com/porech/caddy-maxmind-geolocation) | HTTP hosts and routes |

## fail2ban

CMDdy has a **built-in ban engine** that reads Caddy's access logs and bans addresses that fail too often. The
bans are written to a ban file that the caddy-fail2ban matcher reads, so a ban takes effect **without a
reload**.

You set:

- **Failure codes and paths** that count as a failure (for example 401, 403 and `/wp-login.php`);
- **Counting window** and **maximum failures**;
- **Ban length**, and longer bans for repeat offenders;
- a **whitelist**, and **never ban LAN** addresses;
- whether bans cover every host or only the host where the failures happened.

Hosts can override the rules. An **external ban file** written by the classic fail2ban daemon can be used too.
The fail2ban tab lists active bans with the time left, unban and manual ban buttons, ban history, and addresses
close to a ban.

## CrowdSec

[CrowdSec](https://www.crowdsec.net) shares decisions about malicious addresses. Point CMDdy at your CrowdSec
Local API (URL and bouncer key) and turn on **CrowdSec** per host. HTTP hosts use the HTTP handler, Layer 4 hosts
the L4 matcher. The tab has a connection test, the decision list, an IP lookup, adding and removing decisions,
and whitelists.

## Web firewall (Coraza WAF)

The web application firewall inspects each request with the **OWASP Core Rule Set** and blocks SQL injection,
cross-site scripting, path traversal, remote code execution attempts and more.

| Setting | Meaning |
| --- | --- |
| **Mode** | Off, **Detect only** (log what would be blocked) or **Block** |
| **Paranoia level** | 1 (few false positives) to 4 (strict) |
| **Anomaly threshold** | The score at which a request is blocked; lower is stricter |
| **Rule exclusions** | Rule IDs to switch off, for apps that trigger false positives |
| **Extra directives** | Your own SecLang lines |

Set the defaults globally on **Threat Blocking → Web firewall**, then override per host or per route on their
Threat Blocking tabs. Start with **Detect only**, watch the request history for a while, add exclusions for
false positives, then switch to **Block**.

![Web firewall](screenshots/web-firewall.png)

## GeoIP country filters

Allow or block countries per host or route, using the free **DB-IP** country database or **MaxMind GeoLite2**
(needs a free licence key). The database is downloaded into `data/geoip` and kept up to date.

> **Note:** Country data is approximate and VPNs move people around. Use country filters to cut noise, not as
> the only protection for something sensitive.

## Related

- [Access control](access-control.md) · [Caddy security practices](caddy-security-practices.md) ·
  [Build Center](build-center.md)
