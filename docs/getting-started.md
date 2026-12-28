# Getting started

This page takes you from a fresh install to a working site. For installation on each system (Windows, Linux
packages, Docker, Flatpak, macOS, OPNsense) see [Installation](installation.md).

> **Note:** CMDdy manages Caddy; Caddy serves your sites. If you are new to that split, read
> [What CMDdy is](index.md#what-cmddy-is-and-what-it-is-not) first.

## 1. Start CMDdy and sign in

When CMDdy starts without `--config` and finds no `config.yaml` in any of the
[usual places](configuration.md#configyaml), it:

1. creates the data folder (`data` next to the program, or the one given with `--datadir`);
2. writes `data/config.yaml` with the user `admin` and a new random password, storing **only its bcrypt hash**;
3. prints the password **once** in the terminal (or service log):

```text
================================================================
 First start: created /opt/cmddy/data/config.yaml
 Sign in with  user: admin   password: xxxxxxxxxxxxxxxxxxxx
 This password is shown only now; only its hash is saved.
 Change it later with --hash-password and edit config.yaml.
================================================================
```

Open the web interface at `https://<this machine>:8443`. The certificate comes from CMDdy's own local CA, so
your browser warns the first time. You can trust the CA later from
**CMDdy Settings → Web UI** (see [Application settings](settings.md#web-ui)).

**Changing the admin password or recovering access:**

```sh
cmddy --hash-password 'new-password'
```

Paste the printed hash into `password_hash` in `config.yaml` and restart CMDdy. You can also delete
`config.yaml` (keep a copy if you changed other settings) and restart to get a new random password. Other users
are managed on the Users page.

## 2. Make sure there is a Caddy to manage

CMDdy needs a Caddy executable. If none is found, only the **Build Center** is shown. You can:

- **Build one** in the [Build Center](build-center.md). Go and xcaddy are downloaded into the data folder if
  they are missing, so nothing else needs to be installed.
- **Download the official one**: the newest standard Caddy for this OS and CPU from
  [Caddy's GitHub releases](https://github.com/caddyserver/caddy/releases), checked against the release's checksums.
- **Upload your own** Caddy executable. It is checked first: it must be an executable for this OS and CPU,
  built from Caddy, and answer `caddy version`; anything else is refused.
- **Point to an existing one** by setting `caddy_bin` in `config.yaml`. The change is picked up without a restart.
  The account CMDdy runs as must be able to run the file and open every folder above it; if it can't, the page
  says what is in the way.

Pick the plugins you need while building. Options that need a plugin the running Caddy lacks are shown greyed
out with a **Needs …** badge, so you can always see what a plugin would add.

## 3. Follow the setup guide

After the first sign-in a setup guide opens, and it opens again at every admin sign-in
until it has been completed once (CMDdy records that in its database).
If no Caddy executable is found, its first step gets one: download the official Caddy, upload your own or
build one here. That step can't be skipped or closed. The remaining steps are optional: **Skip** or close the guide to finish.

It asks how your sites are reached:

| Choice | When to use it |
| --- | --- |
| **Local only** | Sites are only used on your LAN. Caddy uses its local CA for certificates. |
| **Directly** | This machine has a public IP, or your router forwards ports 80 and 443 to it. |
| **SSH tunnel** | No public IP (CGNAT, mobile internet). A rented server forwards traffic down an SSH tunnel. See [the SSH tunnel](settings.md#tunnels). |

For the SSH tunnel it asks for the public server, user name and a password or private key, and turns the tunnel
on (forwarding ports 80 and 443 to Caddy). Signing in with a password is fine to start: once connected, the SSH
Tunnel page offers to switch to a key. Choosing local or direct while the tunnel is on offers to turn it off.

It then helps you set an ACME email for public certificates, checks your DNS, and creates your first host.

## 4. Add your first site

1. Go to **Sites & Routes → + Add Host**, or **⋯ → New host from a template** for a ready-made app such as
   Jellyfin, Home Assistant or Nextcloud (see [Templates](templates.md)).
2. Enter the hostname, for example `app.example.com`.
3. In the **Load balancer** section add an upstream, for example `http` · `192.168.1.20` · `8080`.
4. Press **Save**. The host is marked **Pending**.
5. Press **Apply**. CMDdy shows the Caddyfile changes, asks Caddy to validate them, and reloads Caddy. If Caddy
   rejects them, the previous configuration stays active.

![Sites & Routes](screenshots/sites.png)

## 5. Get a public certificate

Open **Certificates & TLS → ACME & DNS-01** and set an ACME email. Caddy then requests certificates from Let's
Encrypt (or ZeroSSL) the first time a site is visited. Ports 80 and 443 must reach this machine, or set up a
DNS provider for the DNS-01 challenge. See [Certificates and TLS](certificates-tls.md).

## 6. Protect it

On the host's **Access Control** and **Threat Blocking** tabs you can add LAN only, IP lists, a sign-in
provider, fail2ban, CrowdSec, the web firewall or a country filter. See [Access control](access-control.md),
[Threat blocking](threat-blocking.md) and [Caddy security practices](caddy-security-practices.md). On its
**Monitoring** tab you can set a health check.

## Finding your way around

Press **Ctrl+K** (**⌘K** on a Mac), or click **Search** at the top right, to find any page, tab, setting or host
by name. Choosing a result opens its place and marks the setting; it never changes anything. Settings in a dialog,
such as the host editor, open the page the dialog belongs to and tell you where to look. The full list is in the
[map of the interface](ui-map.md).

The sidebar groups everything by what it is about. Each page has a few tabs, and the host and route editors use
the same categories, so a setting is in the same place globally and per host.

| Page | Tabs | What you do there |
| --- | --- | --- |
| **Dashboard** | | Caddy status (start, stop, apply), live traffic, backend health, certificates, bans, performance |
| **Sites & Routes** | | Add, edit, reorder, enable or disable hosts, bulk actions, per-host statistics, import from a Caddyfile or Nginx Proxy Manager |
| **Templates** | | Built-in and your own host and route templates; export and import them |
| **Access Control** | Forward auth, Basic auth, IP access lists, caddy-security, Rate limits | Sign-in providers, user groups, reusable allow/deny lists, rate limit zones |
| **Threat Blocking** | Overview, fail2ban, CrowdSec, Web firewall, GeoIP | Test why a request is blocked, bans and ban rules, CrowdSec decisions and connection, firewall defaults, country database |
| **Certificates & TLS** | Certificates, ACME & DNS-01, Wildcards, Storage, Local CA | Certificates in use, ACME email and CA, Let's Encrypt lifetime, DNS provider, wildcard certificates, the local CA |
| **Monitoring & Alerts** | Health checks, Notifications, Statistics, Request history, Statistics API, Status page | Backend checks and down pages, alert channels and events, history retention, the JSON/Prometheus API, the public status page |
| **DNS** | Local DNS, Dynamic DNS | Host overrides on LAN DNS servers and public DNS records kept on your public IP (admins) |
| **Proxy Settings** | Caddy, SSH tunnel, Error pages | Caddy process, ports and HTTPS upgrade, the tunnel, the unknown-host page and custom 401/403/404/429 pages |
| **CMDdy Settings** | Updates, Web UI, Single sign-on, History & backup | CMDdy updates, the web interface certificate, SSO, configuration history and full backups |
| **Build Center** | | Build Caddy with plugins, switch between builds |
| **Users** | | Users, groups, roles and per-area permissions (admins) |
| **Requests**, **Logs** | | Request history; the audit trail, live Caddy logs and tunnel logs |
| **Help** | | The built-in documentation viewer (the files in [docs](index.md)) |
| **My account** (lock icon) | Sign-in security, API tokens, API reference | Two-factor sign-in, passkeys, language, personal API tokens and the REST API reference |

The host editor has the tabs **General, Routes, Certificates & TLS** (HTTP hosts),
**Access Control, Threat Blocking, Monitoring, Notes & Tags** and **Advanced (Code)**. Every option sits in a
titled section. **General** has the sections General (name, enabled, type, hostnames, or the match protocol for
layer-4 hosts), Listeners, Load balancer (policy and the upstreams table) and the options of the host type. The route editor has
**General, Access Control, Threat Blocking, Notes** and **Advanced (Code)**; a route inherits its host's access
control and threat blocking unless you give it its own.

## Automating with the API

Create a token on **My account → API tokens** and send it as
`Authorization: Bearer cmddy_pat_…`. For example, list hosts and apply the configuration:

```sh
curl -H "Authorization: Bearer $TOKEN" https://cmddy.lan:8443/api/hosts
curl -X POST -H "Authorization: Bearer $TOKEN" https://cmddy.lan:8443/api/caddy/reload
```

The OpenAPI 3.1 description is at `https://<host>:8443/api/openapi.json` (import it into Postman, Insomnia or a
code generator).

## Next steps

- [Configuration examples](examples.md)
- [Importing a Caddyfile or Nginx Proxy Manager](importing.md) if you are moving from another setup.
- [Monitoring and alerts](monitoring.md) to be told when a backend goes down.
