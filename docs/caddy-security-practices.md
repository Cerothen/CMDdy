# Caddy security practices

Good habits for any Caddy server, with **where to do each one in CMDdy**. They apply whether you run Caddy
through CMDdy or use the [Caddyfile on its own](standalone-caddyfile.md).

## HTTPS everywhere

Caddy gets certificates automatically and redirects HTTP to HTTPS by default. Keep it that way.

| Practice | In CMDdy |
| --- | --- |
| Use public ACME certificates for public names | **Certificates & TLS → ACME & DNS-01**: set an ACME email |
| Use the local CA for internal names, and trust it on your devices | Host → **Certificates & TLS → Internal**; **Certificates & TLS → Local CA** to download the root |
| Use DNS-01 when ports 80/443 can't be opened, and for wildcards | **ACME & DNS-01 → DNS provider** (needs the caddy-dns plugin) |
| Force HTTPS | **Server Settings → Caddy → Listening ports → HTTPS upgrade**, or per host |
| Send HSTS once HTTPS works everywhere | Host → **Certificates & TLS → HSTS** |
| Allow only modern TLS | Host → **Certificates & TLS → TLS versions** (1.2 and 1.3, or 1.3 only) |
| Test against Let's Encrypt staging first | **ACME & DNS-01 → CA → staging** |

> **Warning:** HSTS tells browsers to refuse plain HTTP for a long time. Turn it on only when the site works
> over HTTPS, and be careful with `includeSubDomains`.

## Expose as little as possible

| Practice | In CMDdy |
| --- | --- |
| Don't answer for names you didn't configure | **Server Settings → Unknown hosts & error pages → Unknown hosts → No response** or 404 |
| Keep admin panels off the internet | Host → **Access Control → LAN only**, or an [IP access list](access-control.md#ip-access-lists) |
| Put a sign-in in front of apps without their own | Host → **Access Control →** forward auth, basic auth or caddy-security |
| Protect only the sensitive part of an app | A [route](routes.md) for `/admin/*` with its own access control |
| Never publish Caddy's admin API | CMDdy keeps it on a Unix socket (localhost on systems without them); don't change `caddy_admin_api` to a public address |
| Don't publish CMDdy's own interface openly | See [CMDdy's own security](security.md#what-you-should-do) |

## Know who is really connecting

If Caddy sits behind another proxy, CDN or tunnel, the address it sees is the proxy's, which breaks IP rules,
bans and logs.

| Situation | In CMDdy |
| --- | --- |
| Behind the CMDdy SSH tunnel | Use the built-in client: it sends the real IP with the PROXY protocol |
| Behind Cloudflare or another proxy | Add `trusted_proxies` with the proxy's ranges (for example on a sign-in provider's extra config, or a host's Advanced (Code) tab), and only then trust `X-Forwarded-For` |
| Layer 4 to a backend that needs the client IP | L4 host → **PROXY protocol** v1 or v2 |

## Stop abuse

| Practice | In CMDdy |
| --- | --- |
| Ban clients that keep failing (password guessing, scanners) | **Threat Blocking → fail2ban**, and turn it on per host |
| Use community block lists | **Threat Blocking → CrowdSec** |
| Block common web attacks | **Threat Blocking → Web firewall** (start in Detect only) |
| Limit request rates on logins and APIs | **Access Control → Rate limits**, per host or route |
| Cut traffic from countries you never serve | Host → **Threat Blocking → GeoIP** |
| Find out why something was blocked | **Threat Blocking → Overview** tester |

## Talk to backends safely

| Practice | In CMDdy |
| --- | --- |
| Prefer HTTPS to backends on other machines | Upstream scheme `https` |
| Only skip certificate checks for backends with self-signed certificates you control | Host → General → Proxy options → **skip upstream TLS verification** |
| Send the right forwarding headers, and no more | Host → General → **Proxy options** (one switch per header) |
| Remove headers that leak backend details | Host → **response headers** (for example `-Server`, `-X-Powered-By`) |

## Add security headers

Common response headers for web apps (test each one with your app first):

```text
Strict-Transport-Security "max-age=31536000"
X-Content-Type-Options "nosniff"
Referrer-Policy "strict-origin-when-cross-origin"
X-Frame-Options "SAMEORIGIN"
Permissions-Policy "camera=(), microphone=(), geolocation=()"
```

In CMDdy add them as **response headers** on the host's Proxy options (or turn on HSTS on the Certificates & TLS
tab), one per line.

## Keep it current and watched

| Practice | In CMDdy |
| --- | --- |
| Update Caddy and plugins for security fixes | **Build Center → Build Caddy**, then switch to the new build |
| Be told about certificate problems and crashes | **Monitoring & Alerts → Notifications** |
| Keep request logs long enough to investigate | **Monitoring & Alerts → Request history** retention |
| Keep configuration history and backups | **Settings → History & backup** |
| Review who changed what | **Logs** → **Audit Log** |

## Related

- [CMDdy's own security](security.md) · [Access control](access-control.md) ·
  [Threat blocking](threat-blocking.md) · [Configuration examples](examples.md)
