# Getting started

This page takes you from a fresh install to a working site. For installation on each system (Windows, Linux
packages, Docker, Flatpak, macOS, OPNsense) see the [README](../README.md#installation).

> **Note:** CMDdy manages Caddy; Caddy serves your sites. If you are new to that split, read
> [What CMDdy is](index.md#what-cmddy-is-and-what-it-is-not) first.

## 1. Start CMDdy and sign in

On the first start CMDdy creates its data folder and a `config.yaml` with the user `admin` and a random
password. The password is printed **once** in the terminal or service log; only its bcrypt hash is saved.

Open the web interface at `https://<this machine>:8443`. The certificate comes from CMDdy's own local CA, so
your browser warns the first time. You can trust the CA later from
**CMDdy Settings → Web UI** (see [Application settings](settings.md#web-ui)).

Forgot the password? Run `cmddy --hash-password 'new-password'`, paste the hash into `password_hash` in
`config.yaml`, and restart CMDdy.

## 2. Make sure there is a Caddy to manage

CMDdy needs a Caddy executable. If none is found, only the **Build Center** is shown. You can:

- **Build one** in the [Build Center](build-center.md). Go and xcaddy are downloaded into the data folder if
  they are missing, so nothing else needs to be installed.
- **Download the official one**: a standard Caddy for this OS and CPU from caddyserver.com.
- **Upload your own** Caddy executable. It is checked first: it must be an executable for this OS and CPU,
  built from Caddy, and answer `caddy version`; anything else is refused.
- **Point to an existing one** by setting `caddy_bin` in `config.yaml`.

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
| **SSH tunnel** | No public IP (CGNAT, mobile internet). A rented server forwards traffic down an SSH tunnel. See [the SSH tunnel](settings.md#ssh-tunnel). |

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
[Threat blocking](threat-blocking.md) and [Caddy security practices](caddy-security-practices.md).

## Next steps

- [Configuration examples](examples.md)
- [Importing a Caddyfile or Nginx Proxy Manager](importing.md) if you are moving from another setup.
- [Monitoring and alerts](monitoring.md) to be told when a backend goes down.
