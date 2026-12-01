# Application settings

The **Settings** page holds what applies to the whole installation. Its tabs are **Caddy**,
**HTTPS & unknown hosts**, **SSH tunnel**, **Web UI**, **Single sign-on** and **History & backup**. Settings that
belong to a feature (fail2ban, health checks, notifications…) live on that feature's page instead, so each
setting has one home. Every tab is split into titled sections, and sections that need a plugin say so in
their title.

Some settings are only in `config.yaml` because CMDdy needs them before the database opens (listen address,
paths, the superuser). See [config.yaml](../README.md#configyaml) in the README.

The colour theme is not a setting: the **◐ / ☀ / ☾** button in the top bar cycles System (follows the
operating system), Light and Dark, and each browser remembers its own choice.

## Caddy

- **Caddy process:** start, stop, restart and reload Caddy; start Caddy automatically when CMDdy starts; restart
  it automatically if it crashes.
- **Listening ports:** the main HTTP and HTTPS ports (80 and 443 by default). Each host can add its own
  [listeners](sites-and-hosts.md#listeners).
- **Applying changes:** show the changes and check them with Caddy before applying (recommended).

## HTTPS & unknown hosts

- **HTTPS upgrade:** force every HTTP(S) host to upgrade from HTTP to HTTPS.
- **Unknown hosts:** what a request for a name you have not configured gets: Caddy's default, 404, a redirect, no
  response, or your own HTML.

## SSH tunnel

For servers without a public IP. CMDdy signs in to a server that has one and asks it to forward ports (80 and
443, or any) down an SSH tunnel to Caddy. Nothing is installed on that server.

- **Built-in SSH client** (default) passes each visitor's real IP to Caddy with the PROXY protocol, so IP rules,
  GeoIP, bans, rate limits and logs see the real visitor. The system OpenSSH or PuTTY plink can be used instead.
- **Key or password** sign-in; the server's host key is remembered on first connect.
- **Server check:** on connect, CMDdy checks over SSH that each forwarded port listens on the public address and
  explains how to fix it if not.
- **Health check through the tunnel:** a round-trip echo through a loopback-only port on the server (37583 by
  default) and a check that Caddy answers.

The server needs `AllowTcpForwarding yes` and `GatewayPorts clientspecified` in `sshd_config`. See
[SSH tunnel: remote server setup](../README.md#ssh-tunnel-remote-server-setup).

## Web UI

- The web interface certificate: CMDdy's local CA (download `ca.crt` here and trust it on your devices), or
  your own certificate and key files.

## Single sign-on

Sign in to CMDdy with **OpenID Connect** (Authentik, Keycloak, Entra ID, Google, Okta, Pocket ID…) or **SAML
2.0**, with automatic account creation, a default role, allowed groups and group-to-role mappings. Admins only.
See [Users and permissions](users-permissions.md#single-sign-on).

## History & backup

- **Configuration history:** every Apply is saved (the last 30). View the diff against the current file and
  restore any of them.
- **Full backup:** one zip with the database, `config.yaml`, the Caddyfile, auth and ban files, and
  certificates.

> **Warning:** A full backup contains private keys, password hashes and API secrets. Store it like a password.

## Related

- [How CMDdy is designed](architecture.md) · [CMDdy's own security](security.md)
