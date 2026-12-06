# Importing a Caddyfile or Nginx Proxy Manager

Move existing sites into CMDdy from a **Caddyfile** or from **Nginx Proxy Manager** (NPM). Open
**Sites & Routes → ⋯ → Import from Caddyfile / NPM...** (also offered by the setup guide).

1. Choose the source, then pick a file or paste the text.
2. Press **Preview**. Every host that would be created is shown, with its destination, any access list, basic
   auth group, IP rules and load balancing, and **notes** about anything that could not be converted exactly.
3. Tick the hosts you want and import them.

Imported hosts **start disabled** (unless you tick **Enable the imported hosts right away**), so nothing
changes until you check them, enable them and press **Apply**. The source file is never changed.

## From a Caddyfile

The importer reads the Caddyfile the way Caddy does: comments, quoted values, one-line blocks, **snippets**
(`(name) { … }` with `import name arg1 arg2` and `{args[0]}` / `{args.0}`), and named matchers.

| Caddyfile | Becomes in CMDdy |
| --- | --- |
| Site addresses (`a.example.com, b.example.com:8443`, `http://…`) | Hostnames and listeners |
| `reverse_proxy` with one or more upstreams | Reverse-proxy host, one upstream row each (scheme, host and port) |
| `lb_policy`, `lb_retries`, `lb_try_duration`, `max_fails`, `fail_duration` | Load balancer settings |
| `health_uri` | An HTTP health check (other `health_*` options are noted) |
| `header_up` (Host, X-Forwarded-*, custom), `header_down` | Proxy options and extra headers |
| `transport http { tls_insecure_skip_verify }` | Skip upstream TLS verification |
| `root` + `file_server [browse]` | Static site |
| `handle`, `handle_path`, `route` with a path | Routes (proxy, static or custom) |
| `uri strip_prefix` | Strip prefix on the route |
| `tls internal`, `tls cert key`, `tls { protocols … }`, `tls { issuer … }` | Certificate source and TLS versions |
| `basic_auth` / `basicauth` with users | A **basic auth group** (hashes kept as they are) |
| `@m not remote_ip private_ranges` + `abort` / `respond 403` | **LAN only** |
| `@m [not] remote_ip` / `client_ip` + `abort` / `respond 403` | IP allow or block list |
| `*.example.com` with `@x host …` + `handle @x` | One host per name, sharing the wildcard certificate |
| The global `layer4` app (needs caddy-l4) | **Layer 4 hosts** with listeners, upstreams and matchers (SSH, TLS SNI/ALPN, HTTP host, regex, or custom) |
| `encode`, `log` | Left out (CMDdy writes its own) |

Global options (`email`, `acme_dns`, `acme_ca`, `admin`, `servers` and others) are listed with a note saying
where that setting lives in CMDdy, because CMDdy owns the global block.

**Anything else** is kept, not lost: a site that cannot be represented exactly becomes a **custom host** with
the original directives as its code, and the note lists which directives caused that. A route that cannot be
mapped becomes a custom route.

## From Nginx Proxy Manager

Use NPM's `data/database.sqlite` (recommended: it includes access list users), or the JSON from its API
(`GET /api/nginx/proxy-hosts?expand=access_list,certificate`).

| NPM | Becomes in CMDdy |
| --- | --- |
| Proxy hosts (domains, forward scheme/host/port) | Reverse-proxy hosts; a forward host like `10.0.0.2/app` sets a prepended path |
| Websockets support, block common exploits, cache assets | WebSocket switch, notes |
| Custom locations | Routes |
| SSL: Let's Encrypt, DNS challenge, custom certificate, Force SSL, HSTS, HTTP/2 | Certificate settings; the DNS provider and custom certificates are noted for you to set up |
| Advanced config: `proxy_set_header`, `add_header`, `proxy_hide_header` | Request and response headers |
| Other advanced nginx lines | Kept in the host's Record Import Information for you to review |
| Access lists: IP allow/deny rules | An **IP access list** (first match wins, default deny) |
| Access lists: users (from the SQLite file) | A **basic auth group** (passwords hashed with bcrypt on import) |
| Redirection hosts | Custom hosts with a `redir` to the target, keeping the path if NPM did |
| 404 hosts | Custom hosts that answer `404 Not Found` |
| Streams | **Layer 4 hosts**, one per transport (TCP and UDP) |

> **Note:** NPM's API hides access list passwords. Users imported from API JSON are dropped with a note, so use
> the SQLite file if you need them, or add the users again afterwards.

Access lists and basic auth groups with the same name as existing ones are reused, not duplicated.

## After importing

1. Read **Record Import Information** (host editor → Notes & Tags) on each host and finish anything they mention.
2. Set up certificates ([Certificates and TLS](certificates-tls.md)): an ACME email, and a DNS provider if the
   source used DNS challenges.
3. Enable the hosts and press **Apply**. The review shows the generated Caddyfile and whether Caddy accepts it.

## Related

- [Sites and hosts](sites-and-hosts.md) · [Layer 4](layer4.md) · [Access control](access-control.md)
