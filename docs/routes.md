# Routes

A **route** is a path inside a host that is handled differently from the rest of the host, for example
`/api/*` going to a different backend, or `/files/*` served from a folder. Routes are listed on a host's
**Routes** tab.

## Route types

| Type | Use |
| --- | --- |
| **Reverse proxy** | Send matching paths to another backend. Optional strip prefix or prepend prefix. |
| **Static** | Serve matching paths from a folder. |
| **Redirect** | Send visitors on matching paths to another URL or path with the status code you pick (301, 302, 303, 307 or 308). `{uri}` in the target keeps the requested path and query. |
| **Custom** | Your own Caddyfile lines for the matching paths. |
| **Inherit from host** | Serves what the host serves, unchanged. Use it to give a path its own access control (for example a public path on a host behind sign-in, which replaces the old "bypass paths"), threat blocking or monitoring. |
| **Layer 4** | For L4 hosts: a matcher that sends some connections to another upstream ([Layer 4](layer4.md)). |

## Upstreams, load balancing and health

A reverse-proxy route has the same **Load balancer**, **Upstreams** and **Upstream request headers** sections
as a host. Its **Health check** can follow the host's check (applied to the route's upstreams) or be its own.
A route whose upstreams are the host's is covered by the host's check. A route backend that is down is a
**partial outage** of the host; see [Monitoring](monitoring.md#host-route-and-sign-in-state).

## Path matchers

The path uses Caddy's path matcher syntax:

| Pattern | Matches |
| --- | --- |
| `/api/*` | `/api/` and everything under it |
| `/login` | exactly `/login` |
| `*.php` | any path ending in `.php` |

Each route becomes a `handle` (or `handle_path` when the prefix is stripped) block in the generated Caddyfile.
Routes are written before the host's main handler, in list order.

### Regular expressions

Turn on **Regular Expression** under the path matcher to match the path with one regular expression instead
of the patterns above. It is off by default. The expression uses Go's RE2 syntax (Caddy's `path_regexp`
matcher) and is tested against the request path only, without the query string.

| Expression | Matches |
| --- | --- |
| `^/api/v[0-9]+/` | `/api/v1/...`, `/api/v2/...` but not `/api/beta/` |
| `^/_matrix/(federation\|key)/` | Matrix federation and key requests |
| `\.(jpg\|png\|webp)$` | paths ending in one of those extensions |
| `^/(?i)admin` | `/admin`, `/Admin`, `/ADMIN...` (case-insensitive) |

Notes:

- Without `^` and `$` the expression matches anywhere in the path: `admin` also matches `/foo/admin-tools`.
- RE2 has no look-ahead, look-behind or back-references.
- The route is written as a named matcher, for example `@cmddy_rt_12 path_regexp ^/api/v[0-9]+/` followed by
  `handle @cmddy_rt_12 { ... }`.
- **Strip prefix** removes a fixed prefix as usual; it isn't taken from the expression.
- The request tester (Simulate a request) uses the same expression to pick the route.

## Inheriting from the host

A route inherits its host's **Access Control** and **Threat Blocking** unless you give it its own. Choose
**Use access control specific to this route** on the route's Access Control tab to set different rules, for example to make
`/admin/*` LAN only while the rest of the site is public. The firewall (WAF) can also be set per route.

Every route can also choose its own **Request History** recording on the Monitoring tab: the same as the host,
off, or only chosen outcomes (for example to stop recording a noisy health endpoint).

## Disabling a route

A disabled route stays saved but is left out of the Caddyfile. This is handy for trying a change without losing
it.

## Example

A host `app.example.com` that sends everything to `10.0.0.5:3000`, except the API:

```caddyfile
app.example.com {
	handle_path /api/* {
		reverse_proxy http://10.0.0.6:8080
	}
	handle {
		reverse_proxy http://10.0.0.5:3000
	}
}
```

In CMDdy: a reverse-proxy host for `app.example.com` with upstream `10.0.0.5:3000`, and a reverse-proxy route
for `/api/*` to `10.0.0.6:8080` with **strip prefix** on.

## Related

- [Sites and hosts](sites-and-hosts.md) · [Access control](access-control.md) · [Templates](templates.md)
