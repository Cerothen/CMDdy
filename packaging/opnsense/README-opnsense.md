# CMDdy on OPNsense

> **Experimental.** This package has not yet been run on OPNsense. Please report what works and what doesn't.

## Install

Copy the package to the firewall and install it as root (Console option 8, or SSH):

```sh
pkg add ./cmddy-<version>.pkg
```

The install:

- creates the `cmddy` account (no login), the data directory `/var/db/cmddy` and the log
  folder `/var/log/cmddy` (if `/var/log` is full or read-only, CMDdy logs to
  `/var/db/cmddy/log/cmddy.log` instead);
- creates `/usr/local/etc/cmddy/config.yaml` with user `admin` and a random password, which
  is printed once during the install, the web UI on port **10440**, and Caddy's ports set to **10080 (HTTP) and 10443
  (HTTPS)**, because OPNsense itself uses 80 and 443;
- enables the service (`/etc/rc.conf.d/cmddy`) and starts it. It also starts at boot;
- adds **Services > CMDdy (Caddy)** to the OPNsense menu: a page with the service status,
  Start/Stop/Restart buttons and an **Open CMDdy** button (it reads the port from config.yaml).
  CMDdy is also listed with the other services (Lobby dashboard and
  System > Diagnostics > Services), where it can be started and stopped;
- adds `configctl cmddy start|stop|restart|status` and a Monit check
  (`/usr/local/etc/monit.opnsense.d/cmddy.conf`) that restarts CMDdy if it stops or its web UI
  stops answering. Turn on **Services > Monit** to use it.

Two packages are built (amd64): `cmddy-<version>-opnsense-amd64.pkg` for OPNsense 26.7 and later (FreeBSD 15), and
`cmddy-<version>-opnsense-fbsd14-amd64.pkg` for OPNsense 26.1 (FreeBSD 14). The built-in updater picks the one that
matches the running FreeBSD version.

## Use

Open `https://<firewall address>:10440`. Add a firewall rule that allows TCP 10440 from your LAN
only. CMDdy needs a Caddy binary: build one in the Build Center (Go is downloaded into the data
directory) or install one with `pkg install caddy` and leave `caddy_bin: caddy` in config.yaml.

To serve sites to the internet, forward WAN ports 80 and 443 to `127.0.0.1` ports 10080 and
10443 (Firewall > NAT > Port Forward), after moving the OPNsense web GUI off port 443
(System > Settings > Administration). The ports can be changed in CMDdy under
Settings > Caddy.

## Service

```sh
service cmddy status|start|stop|restart
tail -f /var/log/cmddy/cmddy.log   # or /var/db/cmddy/log/cmddy.log
```

Updates from CMDdy's Updates tab are installed by a root cron job (`/usr/local/etc/cron.d/cmddy-update`) that
checks `/var/spool/cmddy-update` every minute, downloads the requested release itself, checks it and installs it
with pkg. CMDdy keeps running as its own account. The last result is in `/var/db/cmddy-update/status.json`.

## Status dashboard

The CMDdy page under Services shows a status dashboard that refreshes every 15 seconds: Caddy, host counts,
failing health checks, the SSH tunnel, requests, threat blocking and certificates. It reads CMDdy's Statistics API:
turn it on in CMDdy (Settings > Statistics API) and paste its token on the CMDdy page. The token is kept in
`/usr/local/etc/cmddy/opnsense-stats.token`, readable by root only.

## Remove

```sh
pkg delete cmddy
```

The config (`/usr/local/etc/cmddy`), the data (`/var/db/cmddy`) and the `cmddy` account are
kept so hosts and certificates are never lost. Delete them by hand if you no longer need them.
