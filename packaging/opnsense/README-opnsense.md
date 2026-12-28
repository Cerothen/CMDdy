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
`cmddy-<version>-opnsense-fbsd14-amd64.pkg` for OPNsense 25.7 and 26.1 (FreeBSD 14). The built-in updater picks the one that
matches the running FreeBSD version.

## Use

Open `https://<firewall address>:10440`. Add a firewall rule that allows TCP 10440 from your LAN
only. CMDdy needs a Caddy binary: build one in the Build Center (Go is downloaded into the data
directory) or install one with `pkg install caddy` and leave `caddy_bin: caddy` in config.yaml.

## Web ports 80 and 443

CMDdy needs a working Caddy first: download or build one in CMDdy. The tab links there while there is none.

**Services > CMDdy (Caddy) > Web Ports** gives ports 80 and 443 to Caddy, so no port forwards are needed. The
install doesn't do this by itself. Try it with console access at hand the first time.

| Setting | Meaning |
| --- | --- |
| Web GUI Port | Only shown while the OPNsense web GUI is on port 80 or 443: where it moves to (7443 by default). On any other port it stays where it is. It always answers there, also when CMDdy is stopped, and OPNsense's anti-lockout rule follows it. |
| Forward LAN 80 and 443 to the Web GUI | On (default): opening the firewall by its LAN address without a port still shows the web GUI, through Caddy. Off: the ports are for your sites only, and the web GUI opens on its own port. Whether the web GUI uses HTTP or HTTPS is read from OPNsense and followed when it changes: an HTTPS web GUI shows on 443 and port 80 redirects to it, an HTTP one shows on both. |
| Internal Interfaces | Your internal networks: the forward works on these interfaces' addresses, and firewall rules are added for them. Interfaces that lead to the internet are refused. |
| VPN Networks | Visitors from these networks get the web GUI too: the tunnel network of WireGuard, OpenVPN or IPsec, the other site's network, or `100.64.0.0/10` for Tailscale. Private ranges only. A network that contains an internet interface's address is refused, and dropped if that address changes later. |
| | While Tailscale runs on the firewall, this and the next setting are filled in until you apply settings with it running. |
| Allow VPNs on the LAN Address | Off by default. For VPNs that open connections to the LAN address from the firewall itself, as Tailscale does. CMDdy can't tell their visitors from other programs there. On, those connections get the web GUI unless a proxy's headers show they were passed on by a site. Don't forward raw TCP ports from the internet to the LAN address then. |
| Add Firewall Rules for Ports 80 and 443 Only | Allows TCP 80/443 and UDP 443 to the firewall on the internal and public interfaces. No other port is opened: add your own rules for those, such as 10440 (CMDdy), the web GUI's port or TCP and UDP ports that Caddy forwards. These are basic rules: any block rule of yours that matches the same traffic wins, wherever it is in the list. If a site stays unreachable, add your own pass rules for ports 80 and 443 above that block rule, for example on the WAN interface. |
| Public Interfaces | Where the internet reaches your sites. Only the interface's own address is opened. |

**Use Ports 80 and 443** moves the web GUI if needed, turns off its own redirect from port 80, restarts CMDdy and then checks
that both answer. If one doesn't, everything is put back and the page says why. Apply pending changes in CMDdy first.
**Stop Using Them** undoes it, and so does removing the package.

- While it is on, CMDdy shows the listening ports and the web GUI's host as locked.
- The web GUI host answers only visitors who connect to a LAN address from that LAN's network, or a VPN network you entered. Use the web GUI port
  from other networks.
- If a VPN's visitors read that the web GUI is not shown to connections made by the firewall itself, turn on **Allow
  VPNs on the LAN Address**, or add the VPN's network above and open the firewall's address in it. A VPN network also needs a firewall rule that allows TCP 443 to the firewall: **Add Firewall Rules for Ports 80 and 443 Only** covers interfaces only.
- The bare IP address has a certificate from CMDdy's local CA, so browsers warn until you trust that CA.
- If a site uses client certificates, the address without a port redirects to the web GUI port.
- Logins through Caddy are logged with the visitor's address and count for OPNsense's login lockout: a file in
  `/usr/local/etc/lighttpd_webgui/conf.d` makes the web GUI trust the address Caddy passes on.
- CMDdy still runs without root rights. FreeBSD's `mac_portacl` module allows its account these ports only.
- Setting the web GUI back to 443 under System > Settings > Administration also turns the option off.

From a console, `configctl cmddy webports off` does the same.

Without this option, forward WAN ports 80 and 443 to `127.0.0.1` ports 10080 and 10443 (Firewall > NAT > Port
Forward), after moving the OPNsense web GUI off port 443 (System > Settings > Administration). The ports can be
changed in CMDdy under Settings > Caddy.

## Local DNS

The **Local DNS** tab on the CMDdy page shows whether CMDdy's Local DNS has this firewall's Dnsmasq and Unbound. **Add to
CMDdy** adds one, turned off. Turn on the one your LAN uses in CMDdy under DNS > Local DNS.

- The first one creates the OPNsense user `cmddy-dns` with an API key that both services share. The user has no usable
  password and one privilege, **CMDdy: Local DNS records (API)**: read, add and delete host records, and apply them.
- The records point to the first internal interface of the Web Ports tab, so Caddy must use ports 80 and 443 there.
- A changed web GUI port or LAN address reaches CMDdy by itself, unless you changed that value in CMDdy.
- If the key is deleted in OPNsense, the tab offers **Renew Key**. Removing the package deletes the user.

## Service

```sh
service cmddy status|start|stop|restart
tail -f /var/log/cmddy/cmddy.log   # or /var/db/cmddy/log/cmddy.log
```

Updates from CMDdy's Updates tab are installed by a root cron job (`/usr/local/etc/cron.d/cmddy-update`) that
checks `/var/spool/cmddy-update` every minute, downloads the requested release itself, checks it and installs it
with pkg. CMDdy keeps running as its own account. The last result is in `/var/db/cmddy-update/status.json`.

## Statistics in OPNsense

The top of the CMDdy page shows whether CMDdy and Caddy run, how many hosts there are (and how many fail their health
check) and how many addresses fail2ban blocks. The Overview tab adds bandwidth, requests, certificates and the tunnel.

For the dashboard, edit it (Lobby > Dashboard, the pencil) and add the **CMDdy (Caddy)** widget. Users need the
"Services: CMDdy" privilege to see it.

Both follow the OPNsense theme and need no setup. CMDdy writes a new key to `/var/db/cmddy/opnsense-stats.key`
(readable by CMDdy and root) at every start. It only reads the overall statistics, and works while the Statistics API
is off. Bandwidth counts from the last start of Caddy.

## Remove

```sh
pkg delete cmddy
```

If Web Ports is on, the OPNsense web GUI goes back to its old port.

The config (`/usr/local/etc/cmddy`), the data (`/var/db/cmddy`) and the `cmddy` account are
kept so hosts and certificates are never lost. Delete them by hand if you no longer need them.
