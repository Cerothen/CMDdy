# Threat blocking

Threat blocking stops **known-bad clients and attacks**. The **Threat Blocking** page has the tabs
**Overview**, **fail2ban**, **CrowdSec**, **Web firewall** and **GeoIP**. Each feature needs a Caddy plugin; a
tab whose plugin is missing shows a marker, and its sections are disabled with a **Needs …** badge in the title.

![Threat Blocking](screenshots/threat-blocking.png)

| Feature | Plugin | Works on |
| --- | --- | --- |
| fail2ban | [caddy-fail2ban](https://github.com/Javex/caddy-fail2ban) | HTTP hosts and routes |
| CrowdSec | [caddy-crowdsec-bouncer](https://github.com/hslatman/caddy-crowdsec-bouncer) (`http`, `layer4`, `appsec`) | HTTP and Layer 4 hosts (AppSec: HTTP only) |
| Web firewall | [coraza-caddy](https://github.com/corazawaf/coraza-caddy) | HTTP hosts and routes |
| GeoIP | [caddy-maxmind-geolocation](https://github.com/porech/caddy-maxmind-geolocation) | HTTP hosts and routes |

Hostnames no host serves (the **Unknown Hosts** fallback on the HTTP and HTTPS ports, and names under a wildcard
certificate) get the global checks too: the global fail2ban bans, CrowdSec once an API key is set, the global GeoIP
filter, the web firewall defaults and the rate limits applied to all hosts. They run in the same order as on a host
(dropped connections first, then 403, then 429) before the Unknown Hosts response.

Plain HTTP requests that are only redirected to HTTPS (Force HTTPS, or Caddy's automatic redirect) run the checks
that **close the connection** before the redirect, so a banned or blocked client gets nothing on HTTP either. Checks
that answer 403, 401 or 429 stay on the HTTPS site. A redirect on a non-standard HTTPS port (Caddy's `http_redirect`
listener) has no site block, so no checks run there.

## fail2ban

CMDdy has a **built-in ban engine** that reads Caddy's access logs and bans addresses that fail too often. The
bans are written to a ban file that the caddy-fail2ban matcher reads, so a ban takes effect **without a
reload**.

Where bans are enforced: **Block Banned IPs on Every Host** on the fail2ban tab (off by default) turns fail2ban
blocking on for every HTTP host set to **Inherit global**, the default. On a host's Threat Blocking tab,
**fail2ban Blocking** can instead be set for that host, whatever the global setting says:

- **Off**: requests to the host are ignored. They never lead to a ban, not even by scanner detection, and banned
  clients can reach it.
- **Monitor Only**: failed requests and scanners count towards a ban, but banned clients can still reach the host.
- **Monitor and Block**: banned clients are dropped too.

With **Inherit global** and the global setting off, the host is only watched for scanners. A route that turns on
fail2ban for itself keeps its host watched, also when the host is **Off**.

A host set to **Monitor and Block** can turn off **Include Global Bans** (on by default, with the current number of global
bans beside it) to drop only its own bans; with **Inherit global** the global bans always apply. The host's
**Bans on This Host** table lists only that host's own bans, five per page, with a search box.

Manual bans take an IP address or a **CIDR range** (`203.0.113.0/24`, `2001:db8::/48`; host bits are cleared,
`/0` is refused). caddy-fail2ban only matches exact addresses, so active ranges are written into the Caddyfile
as a `remote_ip` matcher, and CMDdy reloads Caddy by itself when a range is banned, lifted or expires. If other
changes are waiting to be applied, or Caddy is stopped, the fail2ban hosts are marked as pending instead.

You set:

- **Failure codes and paths** that count as a failure (for example 401, 403 and `/wp-login.php`);
- **Counting window** and **maximum failures**;
- **Ban length**, and longer bans for repeat offenders;
- a **whitelist** (**Never Ban These IPs**: IP addresses, CIDR ranges or hostnames), and **never ban LAN** addresses.
  Hostnames are looked up every 10 minutes; when one moves to a new address, the old address stays whitelisted
  for 6 hours. A change reloads Caddy automatically (or marks fail2ban hosts as pending if other changes are unapplied);
- whether bans cover every host or only the host where the failures happened;
- what banned clients get: the **connection closed** (default) or **403 Forbidden**.

Hosts can override the rules. An **external ban file** written by the classic fail2ban daemon can be used too.
The fail2ban tab has three cards: **Banning** (settings for every ban, such as the whitelist and what banned
clients get), **Failed Requests** (the rules above) and **Scanner Detection**. The **Overview** tab lists bans with the time left,
unban and manual ban buttons, an **extend** menu (by 15 minutes up to 30 days, or permanent), filters for status
(active, lifted or expired), host, source, ban length and a search box, and the addresses close to a ban. The
bans table does not redraw by itself: when bans change, its **Refresh** button turns on.

If the running Caddy lacks caddy-fail2ban, the ban engine stands idle: it counts no failures, makes no bans
(scanner bans included), refuses manual bans, and the Overview shows **Not enforced** instead of protected hosts.
It starts again on its own once Caddy is built with the plugin.

### Scanner detection

The same engine also bans **scanners**, on every HTTP host whose **fail2ban Blocking** is not **Off** and on
requests to unknown hostnames. A scanner ban covers every fail2ban host, uses the fail2ban whitelist and response, and
shows a **scanner** badge in the ban list. Within the **counting window** (default 5 minutes) a client is banned
(default 1 day, doubled for repeat offenders) after:

- **Probe requests** (default 3): requests for paths no visitor asks for, such as `/.env`, `/.git/config`,
  `phpinfo.php` or cloud key files. They count whatever the response, so apps that answer 200 for every path are
  covered. The list is editable (`*` is a wildcard; case and query strings are ignored). **Count Missing .php Pages** (on by
  default) also counts every `.php` path a host answers with 404.
- **Missing paths** (default 30): different paths answered 404; browser filler requests (favicon, manifest)
  don't count. With **Go Easier on Active Visitors** (off by default) neither do those of an address with 20 or
  more successful requests within the counting window.
- **Unknown host requests** (default 5): requests to hostnames, bare IPs or ports that no host serves. These only
  reach Caddy's log when **Unknown Hosts** is set to something other than Caddy Default. Raw TCP port scans never
  reach Caddy; block those with a firewall.

Set a threshold to 0 to turn that check off.

**Ban Known Scanner Agents** (on by default) bans a client on its first request when its user agent contains an
entry of **Scanner Agents**, such as ModatScanner, CensysInspect or zgrab. That first request is still answered. The
list is editable, one per line (`*` is a wildcard, case is ignored); entries that also match normal browsers are refused.

**Group Addresses By** counts the requests of neighbouring IPv4 addresses together: a network size from /8 to /32
(default /24, 256 addresses) or Off. Once a network reaches a threshold, the address that reached it is banned, and
so is each further address of it that adds to the count. Its other addresses are not banned. IPv6 addresses are
grouped by /64. Grouping only applies to scanner detection, not to failed requests.

**Official documentation:** [caddy-fail2ban](https://github.com/Javex/caddy-fail2ban) (the Caddy matcher that
reads the ban file) and [fail2ban](https://github.com/fail2ban/fail2ban) (the classic daemon, for an external
ban file).

## CrowdSec

[CrowdSec](https://www.crowdsec.net) shares decisions about malicious addresses. Point CMDdy at your CrowdSec
Local API (URL and bouncer key) and choose where it blocks: **Use CrowdSec on Every Host** on the CrowdSec tab
(off by default) covers every host set to **Inherit global**, the default, and a host's **CrowdSec Blocking** can
instead be **Enabled** or **Disabled** whatever the global setting says. Hosts that had CrowdSec turned on before
this setting existed were set to **Enabled**; the rest inherit. HTTP hosts use the HTTP handler, Layer 4 hosts
the L4 matcher. The tab has a connection test, the decision list, an IP lookup, adding and removing decisions,
and whitelists. **Blocked Clients Get** chooses **403 Forbidden** (default) or **connection closed** for HTTP
hosts; closing the connection needs caddy-crowdsec-bouncer v0.13 or later (CMDdy turns on its
`enable_caddy_error` option and closes the connection in each host's `handle_errors`).

### AppSec

**AppSec** is CrowdSec's own web application firewall. Caddy sends each request to the AppSec component of your
CrowdSec server before it reaches the backend, and blocks the ones it rejects. It needs the **CrowdSec AppSec** module
([Build Center](build-center.md)) and an AppSec data source in CrowdSec
([AppSec quickstart](https://docs.crowdsec.net/docs/appsec/intro)).

| Setting (CrowdSec tab › **AppSec (WAF)**) | Meaning |
| --- | --- |
| Use AppSec on Every Host | Covers HTTP hosts set to **Inherit global** and unknown hostnames. Off by default. A host's **AppSec** setting can be **Enabled** or **Disabled** instead; its routes follow it. |
| AppSec URL | Where AppSec listens, such as `http://127.0.0.1:7422`. AppSec uses the bouncer API key above. |
| If AppSec Is Unreachable | **Fail Closed** (default, as in the plugin): visitors get an error while AppSec can't be reached, refuses the key or fails. **Fail Open**: requests pass unchecked. Needs caddy-crowdsec-bouncer v0.11 or later. |

- The CrowdSec whitelists and **Blocked Clients Get** apply to AppSec too. Blocks show in Request History as CrowdSec,
  with the reason `crowdsec appsec rule`.
- AppSec inspects the first 10 MB of a request body. The rest of a larger upload passes unchecked.
- If the URL has a wrong path, AppSec answers 404 and the plugin lets every request through. Test with a request that
  AppSec should block, such as `/.env`.
- AppSec comes from the same plugin as the bouncer, so it can't currently be built together with Coraza either.
  Choose one of the two firewalls.
- AppSec looks at single requests. To detect scans and password guessing, CrowdSec also needs the access log.

### Let CrowdSec read the access log

The connection above only enforces decisions CrowdSec already has: blocklists, manual bans and what it detected
elsewhere. To let CrowdSec detect attacks on your hosts, it must read Caddy's access log:

1. In **Settings › Caddy › Logging**, set **Access Log File** to **JSON**. CMDdy writes `logs/caddy/access.log` in
   the data folder. CrowdSec can't read the Standard format.
2. On the CrowdSec machine, install the Caddy parser and scenarios: `cscli collections install crowdsecurity/caddy`.
3. Add the file to CrowdSec, for example as `/etc/crowdsec/acquis.d/cmddy.yaml`, and restart CrowdSec:

   ```yaml
   filenames:
     - /var/lib/cmddy/logs/caddy/access.log
   labels:
     type: caddy
   ```

   Name the file exactly. A pattern such as `*.log` can also match a file that was just rotated and count its
   requests twice.
4. Check it: `cscli metrics show acquisition parsers` lists the file with parsed lines after a few requests.

The files are readable only by CMDdy's account and root, so CrowdSec must run as root (its packages and image do).

**Docker:** give CrowdSec the logs folder only, read-only, and use the path inside its container:

```yaml
services:
  cmddy:
    volumes:
      - cmddy-data:/data
      - cmddy-logs:/data/logs
  crowdsec:
    image: crowdsecurity/crowdsec
    environment:
      COLLECTIONS: crowdsecurity/caddy
    volumes:
      - cmddy-logs:/var/log/cmddy:ro      # access log: /var/log/cmddy/caddy/access.log
      - ./acquis.yaml:/etc/crowdsec/acquis.d/cmddy.yaml:ro
```

Requests to hostnames you don't serve are logged only while fail2ban's scanner detection is on.

If Caddy is behind another proxy, set **Trusted Proxies** first. Otherwise CrowdSec sees, and may ban, the proxy's
address.

**Official documentation:** [CrowdSec documentation](https://docs.crowdsec.net/) (installing the agent and Local
API, creating a bouncer key with `cscli bouncers add`, scenarios and blocklists) and
[caddy-crowdsec-bouncer](https://github.com/hslatman/caddy-crowdsec-bouncer) (the Caddy HTTP, Layer 4 and AppSec
modules).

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
Threat Blocking tabs. Start with **Detect only**, watch **Firewall events** for a while, add exclusions for
false positives, then switch to **Block**.

**Official documentation:** [Coraza](https://coraza.io/) (the WAF engine and its SecLang directives, for
**Extra directives**), [coraza-caddy](https://github.com/corazawaf/coraza-caddy) (the Caddy module) and the
[OWASP Core Rule Set documentation](https://coreruleset.org/docs/) (paranoia levels, anomaly scoring and tuning
false positives).

![Web firewall](screenshots/web-firewall.png)

### Firewall events and false positives

**Threat Blocking → Firewall events** lists the requests the firewall scored since CMDdy started (the last
1,000, kept in memory): time, host, client, request, whether it was blocked or only detected, the anomaly score
and the rules that matched. **Most frequent rules** shows which rules fire most. **Blocked only** hides the
detections.

**Explain** opens one request: the rules that added to its score, with the Core Rule Set group (SQL injection,
cross-site scripting…), the part of the request that matched (such as `ARGS:q` or `REQUEST_COOKIES:session`)
and the matched data, and why it was blocked or let through.

If the request was legitimate, **This was a false positive** fills in the narrowest exclusion:

| Field | Filled in with | Rendered as |
| --- | --- | --- |
| **Where** | The request's host (or every host, for editors and admins) | Only in that host's firewall blocks |
| **Paths starting with** | The request's path, or the directory above it when the last part looks like an id | `SecRule REQUEST_FILENAME "@beginsWith …" "…,ctl:ruleRemoveById=…"` before the rules load |
| **Only for** | The matched variable | `ctl:ruleRemoveTargetById=…;ARGS:q`, or `SecRuleUpdateTargetById … "!ARGS:q"` without a path |

Leave the path empty to exclude on every path, and the variable empty to turn the whole rule off. Exclusions
are listed under **Rule exclusions**, are recorded in the audit log, and take effect on the next Apply.

CMDdy adds one rule (id 9999) to each firewall block that logs the host and total score of every scored
request, so events can name the host: Coraza's own lines only carry the server address.

## GeoIP country filters

Allow or block countries, and provinces or states, per host or route, using the free **DB-IP Lite** database or
**MaxMind GeoLite2** (needs a free licence key). The database is downloaded into `data/geoip`.
**Refresh database** (Threat Blocking → GeoIP → Database File) downloads the latest copy from the same source
and reloads Caddy so it reads the new file; pending edits stay unapplied. DB-IP publishes a new file monthly.
**Automatic Updates** (same section) does this by itself once the file is 1, 4, 7, 14 or 30 days old (default
**Never**); a failed update keeps the current file, is retried 6 hours later and is recorded in the audit log. A
database at your own path is never replaced.

**Level of Detail** (Threat Blocking → GeoIP → MaxMind GeoLite2) picks which GeoLite2 database is downloaded. DB-IP
Lite is always a Country database, because its free City file has no province codes for Caddy to match.

| Level | Knows | Use it for |
| --- | --- | --- |
| **Country** (default) | Countries | A small file; whole-country filters |
| **City** | Countries, provinces and states | Province filters, provinces in the request history and on the map |

Country filters work the same with both, so you can switch at any time. There are no filters for single cities.

With a City database the country list also finds provinces: type `ont` and pick **Ontario, Canada**. Adding a country
adds all of it (**Canada: All**); click its chip, or the arrow beside it in the list, to choose provinces instead.
Provinces are stored as ISO 3166-2 codes such as `CA-ON`. An address whose province isn't known matches no province:
an allow list turns it away and a block list lets it through. CMDdy refuses to apply province filters while the
database in use has no provinces, because Caddy couldn't check them.

**Provinces of Past Requests** (same tab) looks up the province of requests recorded before you had a City database.
It fills in blanks only, in the background, and can be cancelled. An address that has moved to another country since
is left alone.

A **global country filter** (Threat Blocking → GeoIP) applies to every host. Each host or route picks one of:
**Inherit global** (the default), **None** (no country filter), **Only allow listed** or **Block listed** with its own
countries. **Blocked Clients Get** (on the same card) chooses **403 Forbidden** (default) or **connection closed** for
every country filter.

> **Note:** Location data is approximate, provinces more so than countries, and VPNs move people around. Use country filters to cut noise, not as
> the only protection for something sensitive.

**Official documentation:** [caddy-maxmind-geolocation](https://github.com/porech/caddy-maxmind-geolocation),
[MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) and
[DB-IP Lite](https://db-ip.com/db/lite.php).

## Related

- [Access control](access-control.md) · [Caddy security practices](caddy-security-practices.md) ·
  [Build Center](build-center.md)
