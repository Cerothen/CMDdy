# How CMDdy is designed

CMDdy is an **advanced Caddyfile generator and Caddy server supervisor**. It is not a web server or a reverse
proxy: every byte of your visitors' traffic is handled by Caddy. This page explains the parts and how they fit.

```text
            your browser
                 │  HTTPS :8443 (web interface + REST API)
                 ▼
 ┌──────────────────────────────────┐        builds with Go + xcaddy
 │              CMDdy               │ ─────────────────────────────────► data/bin/caddy-…
 │  web UI · API · database (SQLite)│
 │  Caddyfile generator             │ ── loads config via admin API (not written to disk)
 │  supervisor · health · stats     │ ── caddy validate / reload (admin API on a Unix socket)
 └──────────────────────────────────┘
                 │ starts, restarts, reads logs and metrics
                 ▼
 ┌──────────────────────────────────┐
 │              Caddy               │ ◄── visitors on :80 / :443 (and any L4 ports)
 └──────────────────────────────────┘
                 │ reverse_proxy / file_server / layer4
                 ▼
           your backends
```

## The parts

### Web interface and API

A single-page app built into the CMDdy executable, and a REST API that the page itself uses. Everything the page
can do is available to [API tokens](users-permissions.md#api-tokens). The API is described by an OpenAPI 3.1
document at `/api/openapi.json`.

### Database

CMDdy uses two embedded SQLite databases (no external database server is needed):

- **Configuration & state database (`cmddy.db` — normalized):** Stores settings, hosts, routes, users,
  statistics and audit entries in normalized tables with foreign-key constraints and lookup/join queries
  rather than duplicated configuration copies. Runtime state flags (such as first-run setup completion and
  snapshot limits) live in the `app_state` table rather than `config.yaml`.
- **Request history database (`requests.db` — speed-optimized):** Kept separate and tuned for high-throughput
  writes, filtering and retention trimming (`WAL` mode, denormalized request rows and targeted indexes) so
  traffic logs never contend with configuration reads or writes.

The database has a schema version. When a new CMDdy version changes the schema, it first copies the
database to `cmddy.db.pre-v<N>-<time>.bak` next to it (the newest 5 copies are kept) and then upgrades it
step by step; a failed step is rolled back and CMDdy does not start. Hosts are linked to forward auth
providers, basic auth groups and access lists with foreign keys, and a user's two-factor secret, passkeys,
API tokens and sign-ins follow a rename and are removed with the user. Audit entries older than a year are
removed.

### Caddyfile generator

The generator turns the database into a Caddyfile. Its design rules:

- **The Caddyfile is the only output.** CMDdy does not push JSON into Caddy behind your back. What you see on the
  Apply review is exactly what Caddy runs.
- **Readable output.** Each host block starts with a comment naming the host, and sections are commented
  (access control, threat blocking, routes). **Advanced (Code) → Show where each line comes from** explains
  every generated line.
- **Order is explicit.** Hosts are written in list order. Inside a host, access control and authentication run
  before any handler, then routes, then the host's main handler.
- **Repeated blocks are shared snippets.** Blocks that would otherwise be repeated in many hosts are defined
  once at the top and imported where they apply: custom error pages (`cmddy_error_pages`), each host's maintenance
  and backend-down page switch, one import line each with the host's page file and bypass addresses as arguments
  (`cmddy_maint_page`, `cmddy_maint_page_bypass`, `cmddy_down_page`, all serving through `cmddy_page_503`), each host's GeoIP country filter (`cmddy_geoip`, with the
  database, allow or deny, and countries as arguments; a filter that lists provinces is written out in the host instead), the web application firewall when the host adds no
  exclusions or directives of its own (`cmddy_waf`), the fail2ban checks (`cmddy_fail2ban` and
  `cmddy_fail2ban_wl` with the matcher, ban file and whitelist as arguments, `cmddy_fail2ban_ranges` for banned
  CIDR ranges), the CrowdSec bouncer (`cmddy_crowdsec`, `cmddy_crowdsec_wl`), and a host's access rules when
  several of its routes inherit them (`cmddy_h<id>_rules`, defined just before the host). IP access lists that read list files or downloads are named
  routes (`cmddy_acl_<id>`, used with `invoke`), so Caddy loads their addresses once instead of once per host; a
  Caddy without the `http.handlers.invoke` module gets them as snippets. An import is spliced in
  at its own place, so the order of the checks is unchanged. Diffs and the applied configuration use this form; a
  single host's Caddyfile download and **Export full Caddyfile without snippets** write the snippets out in place.
- **Your own lines stay inside their block.** Custom Caddyfile lines added on a host's Advanced (Code) tab are
  checked so that they cannot close the block early or break out into the global options.
- **Missing plugins never break Apply.** If a feature needs a plugin the running Caddy lacks, it is left out
  with a `# WARNING:` comment, and you are told which plugins are missing. See
  [Build Center and plugins](build-center.md#missing-plugins).
- **Secrets are redacted in views.** DNS tokens, client secrets and password hashes are shown as
  `[redacted]` in diffs, history and exports by non-admins.

### Supervisor

The supervisor owns the Caddy process:

- starts Caddy when CMDdy starts, and restarts it after a crash with back-off;
- validates every Caddyfile before use (`caddy validate`) and rolls back if Caddy rejects a reload;
- talks to Caddy's admin API, which is a Unix socket only the CMDdy account can open;
- reads Caddy's logs (Logs page, request history, the fail2ban engine) and metrics (dashboard, statistics);
- guards the Caddyfile: if another program edits it, the change is saved aside, the expected file is restored,
  and you are notified.

### Background services

Health checks, the fail2ban engine, CrowdSec lookups, certificate expiry checks, notifications, the status
page, maintenance schedules and the SSH tunnel all run inside CMDdy. Several of them work by writing small files
that the Caddyfile reads (ban lists, down pages, maintenance pages), so they take effect **without a Caddy
reload**.

### Build Center

Builds Caddy from source with `xcaddy`, which is the standard tool from the Caddy project for adding plugins.
Builds are kept side by side in `data/bin` so you can switch between them. See [Build Center](build-center.md).

The web UI's layout, components and rules are described in [STYLEGUIDE.md](../STYLEGUIDE.md).

## What happens when you press Apply

1. The generator renders the complete Caddyfile from the database.
2. CMDdy compares it with the running one and shows the review: the hosts that changed and a line-by-line diff.
3. Caddy validates the new file. Errors are shown in Caddy's own words.
4. Missing plugins are listed, with the choice to build a Caddy with them or to apply without those features.
5. The file is written, a copy is saved in `history/` (the last 30 are kept), and Caddy reloads it through the
   admin API. If the reload fails, the previous file is restored.

## Where things are kept

See [The data folder](configuration.md#the-data-folder). The important points: back the folder up,
and keep backups private, because it holds private keys, password hashes and API secrets
([Security](security.md)).

## Why a Caddyfile and not a proxy of its own

- **Proven server.** Caddy is a mature, memory-safe server with automatic HTTPS. CMDdy adds management, not a new
  data path to trust.
- **No lock-in.** The Caddyfile is plain text you can read, version, export and run elsewhere
  ([Using the Caddyfile without CMDdy](standalone-caddyfile.md)).
- **Separation of duties.** CMDdy stops Caddy when it shuts down, but the configuration Caddy runs never
  depends on CMDdy's code: the same Caddyfile works with a Caddy started any other way.
