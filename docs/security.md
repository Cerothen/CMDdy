# CMDdy's own security

CMDdy controls the server that faces the internet, so it must be harder to attack than the sites behind it.
This page describes how it protects itself and what you should do. For advice about the sites themselves see
[Caddy security practices](caddy-security-practices.md).

## Design choices that limit risk

- **CMDdy does not handle visitor traffic.** It is a Caddyfile generator and supervisor, not a proxy, so a bug
  in CMDdy's web interface is not reachable by your sites' visitors unless you publish the interface itself.
- **Caddy's admin API is locked down.** It is a Unix socket only CMDdy's account can open, so other
  local users and processes cannot reconfigure Caddy. On other systems it listens on localhost only.
- **Every change is validated.** Caddy checks each new Caddyfile before it is used, and a rejected file is rolled
  back, so a mistake cannot take your sites down.
- **Your own Caddyfile lines are contained.** Lines added on a host's Advanced (Code) tab are checked so that
  they cannot close the host block or reach the global options.
- **Missing plugins fail safe.** A host set to use caddy-security fails closed (403) if the plugin is missing.
- **Strict inputs.** Ports, hostnames, IP addresses, emails and URLs are checked in the browser as you type. The
  server checks again before saving: ports must be 1–65535, single values must be one token, and no field can
  carry line breaks or braces that would inject Caddyfile syntax.
- **Build integrity.** Plugin module paths and versions are validated so a stored plugin cannot smuggle extra
  build flags, and the Go toolchain downloaded by the Build Center is verified against the Go checksum database.

## Sign-in and sessions

- Passwords are stored as **bcrypt** hashes. The first-start password is printed once and never stored in clear.
- **Lockout** after repeated failed sign-ins, and sign-in takes the same time whether or not a user exists.
- **Two-factor sign-in** (TOTP) and **passkeys**, and **single sign-on** with OIDC or SAML
  ([Users and permissions](users-permissions.md)). Single sign-on is off until an admin adds and enables a
  provider. The protocol work is done by maintained libraries: OpenID Connect by
  [go-oidc](https://github.com/coreos/go-oidc) and [x/oauth2](https://pkg.go.dev/golang.org/x/oauth2), SAML by
  [crewjam/saml](https://github.com/crewjam/saml), passkeys by [go-webauthn](https://github.com/go-webauthn/webauthn).
- Sign-in tokens and API tokens are stored only as **SHA-256 hashes**, so a copy of the database holds no usable
  sign-ins. Changing a password or deleting a user signs them out everywhere; a role change applies on their next
  click.

## The web interface

- **HTTPS by default** with a certificate from CMDdy's local CA, or your own certificate.
- **CSRF protection** (`Sec-Fetch-Site` and `Origin` checks), a **Content-Security-Policy** that allows only
  CMDdy's own scripts and styles, **no framing**, `Cache-Control: no-store` on API answers, request size limits
  and server timeouts.
- The Help viewer renders Markdown without allowing HTML, and only serves the documentation files it ships with.

## Secrets

- **Encrypted at rest.** DNS provider credentials and the stored settings that contain client secrets, tokens
  and passwords (single sign-on, caddy-security, notifications, SSH tunnel, statistics API) are encrypted in the
  database with AES-256-GCM. The key is a random value in `secret.key` next to the database (`0600`). This
  keeps those values out of copies of the database file. It does not help against someone who can read the
  whole data folder, because the key is there too. Back up `secret.key` with the database: without it the
  encrypted values cannot be read and must be entered again. Full backups include it.
- Caddy needs the real values, so the generated Caddyfile still contains them. It is never written to disk:
  CMDdy keeps it in the database (encrypted like the other secrets) and loads it into Caddy through the admin API
  (a Unix socket). The `Caddyfile` in the data folder is only a bootstrap that opens the admin API, and
  every config sets `persist_config off`, so Caddy doesn't save it either (`autosave.json`). Validation passes it
  to Caddy on standard input (on Windows through a temporary file that is removed right away). Snapshot
  Caddyfiles in `history/` are encrypted too.
- Credentials in the generated Caddyfile (DNS tokens, CrowdSec and other API keys, OAuth client secrets,
  signing keys, password hashes) are shown as `[redacted]` in diffs, history, validation output, and in exports
  by anyone who is not an admin.
- Exporting a certificate's private key is admin-only and recorded in the audit log.
- On Linux and macOS the data folder is `0700`, and the database, `config.yaml`, the Caddyfile, snapshots and
  `.basicauth` files are `0600`.

## Audit

The **Audit Log** tab of the **Logs** page records changes, sign-ins, key and Caddyfile exports, and user management.

## What you should do

1. **Do not expose port 8443 to the internet.** The web interface uses HTTPS (trust the local CA from
   **CMDdy Settings → Web UI**, or set your own certificate). Use it over your LAN or a VPN, or publish it through Caddy as a
   host with HTTPS and an access rule (LAN only, an IP list, or a sign-in provider), then bind CMDdy to localhost
   with `--listen 127.0.0.1:8443`. See [the example](examples.md#publishing-cmddy-itself-safely).
2. **Turn on two-factor sign-in** for every admin, and give each person their own account with the least access
   they need.
3. **Keep backups private.** Full backups and the data folder contain private keys, password hashes, API tokens
   and SSH keys.
4. **Keep Caddy current.** Rebuild in the [Build Center](build-center.md) now and then for Caddy and plugin
   security fixes, and keep CMDdy up to date.
5. **Use API tokens with the smallest scope** and an expiry.
6. **Prefer SSH keys** for the tunnel, with a dedicated account on the server.
7. **Back up `secret.key` with the database.** DNS credentials and other stored secrets are encrypted with it;
   without it they must be entered again. Full backups include it.
8. **Check dependencies for known vulnerabilities** when building from source: `go install
   golang.org/x/vuln/cmd/govulncheck@latest && govulncheck ./...`.

The Go toolchain that the Build Center downloads is checked against the Go checksum database
(sum.golang.org) before it is used. Set `GOSUMDB=off` only if that server is unreachable and you trust your
`GOPROXY`.

## Known trade-offs

- The SSH tunnel trusts the server's host key on first use.
- The statistics API token may be passed in the URL for tools that cannot set headers; restrict it with the IP
  allow list.
- **Test upstreams** can reach any address you type (editors only, by design).

## Reporting a problem

If you find a security problem in CMDdy, please report it privately to the maintainer rather than in a public
issue.
