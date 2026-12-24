# Local DNS

**DNS > Local DNS** (administrators only) keeps host overrides on your LAN DNS servers, so devices
on your network reach your sites straight at CMDdy's LAN address instead of going out through the router (no
hairpin NAT needed).

![Local DNS](screenshots/local-dns.png)

For every synced hostname CMDdy keeps one A record (and one AAAA record when an IPv6 address is set) on each
enabled server. **CMDdy only changes or removes records it created.** It keeps a list of them in its database.
A record for a synced hostname that someone else made is left alone and listed under **Not Managed by CMDdy**:
*Already Set* when it already points at CMDdy's address, *Conflict* when it points elsewhere. Delete it on the
server to let CMDdy manage that hostname.

## Supported servers

| Server | What CMDdy edits | Sign-in |
| --- | --- | --- |
| AdGuard Home | DNS rewrites | Admin username and password |
| Pi-hole v6 or newer | Local DNS records | App password (Settings > Web interface / API), or none |
| OPNsense Unbound | Unbound host overrides (applied with a reconfigure) | API key and secret of a user allowed to edit Unbound |
| OPNsense Dnsmasq (25.1+) | Dnsmasq hosts (applied with a reconfigure) | API key and secret of a user allowed to edit Dnsmasq |
| Technitium DNS | A/AAAA records in an authoritative zone | API token |
| UniFi Network (8.2+) | DNS records (Settings > Routing > DNS, or Policy Engine on newer versions) | API key, or a local admin's username and password |
| OpenWrt (GL.iNet with LuCI too) | Dnsmasq hostnames (Network > DHCP and DNS > Hostnames) | root, or a user allowed to edit the dhcp config |

Add as many servers as you like with **+ Add Server**. **Test connection** signs in and counts the records the
server holds for the synced hostnames. Use **Skip TLS Verify** only for a server on your own network that uses
a self-signed certificate. Credentials are stored encrypted with `secret.key`.

- On an **OPNsense** firewall that runs CMDdy itself, add its services from Services > CMDdy > Local DNS there: that
  also makes the API key.
- **OPNsense** stores a name as host and domain, so single-label names (`nas`) are skipped there. Records carry
  the description `CMDdy`.
- **Technitium** needs a zone. Set **Zone** to put every record in one zone (for example `home.lan`). Leave it
  blank to use the closest zone the server is authoritative for. With **Create Zone per Host** on (default), a
  hostname that no zone holds gets a primary zone named exactly after it, so the rest of its domain still
  resolves normally. CMDdy deletes such a zone again once it holds only its SOA and NS records.
- **UniFi** works with UniFi OS consoles (Dream Machine, Cloud Gateway, Cloud Key; URL `https://192.168.1.1`)
  and the self-hosted UniFi Network Server (URL `https://host:8443`); CMDdy finds out which one it is talking
  to. **Sign In With** *API Key* (Settings > Control Plane > Integrations, UniFi OS with Network 9 or newer) or
  *Username and Password* of a local admin without two-factor sign-in, which also works on older consoles and
  on the Network Server. **Site** is the site's short name from the address bar (`default` for the first site).
  Consoles usually have a self-signed certificate, so turn on **Skip TLS Verify**.
- **OpenWrt** is reached through the API LuCI uses (`/ubus`), so LuCI must be installed. CMDdy adds hostname
  entries to the `dhcp` config and commits it, which reloads dnsmasq. **GL.iNet** routers run OpenWrt: install
  LuCI under Advanced Settings and use its address. A user other than root needs an rpcd ACL that allows `uci`
  read and write on `dhcp`.

## LAN address

**IP mode:** *Detected* uses the address of the interface CMDdy's default route goes through, checked on every
sync. In a container that is usually the container's own address: choose *Entered* and type the host's LAN
address. **IPv6 address** is optional. These addresses are shared by every server.

## Server settings

Each server's dialog has these tabs:

- **Connection:** provider, URL and sign-in, plus an **Address Override** for this server only (for example one
  that serves another VLAN).
- **Hosts:** *All Hosts Except Those Picked* (default) or *Only the Hosts Picked*. Pick hosts from a searchable
  list (type part of a host's name or hostname; Enter picks the first match). Only enabled web hosts count.
  IP addresses and `localhost` are skipped, and so are wildcards (`*.example.com`) unless picked under
  **Wildcards** (see below). The tab lists the hostnames the server syncs now.
- **Schedule:** **Sync interval** is how often this server is checked and corrected (default 15 minutes; 0 =
  only by hand and after applying). A sync puts back records deleted on the server and moves them when the
  address changes. **Sync after apply** syncs it a few seconds after the Caddy configuration is applied.
- **Notes.**

### Wildcards

Under **Hosts > Wildcards**, pick which wildcard names (from your wildcard certificates and from enabled hosts) this
server gets a record for. None are picked by default: a wildcard sends **every** name under the domain that has no
record of its own on the server to CMDdy, also names hosted elsewhere. A record goes away when you unpick it, or when
no wildcard certificate or enabled host has that name any more.

| Server | Wildcards |
| --- | --- |
| AdGuard Home | Yes |
| Technitium DNS | Yes, in a zone that already holds the domain. CMDdy doesn't create one for a wildcard, because it would also answer for the domain's own records |
| OPNsense Unbound | Yes, the domain itself (`example.com`) included. Unbound can't have records under a wildcard, so CMDdy leaves its own names there to the wildcard. If you made an override or alias under it, the wildcard is not added and is listed under **Not Managed by CMDdy**. It can't be used for OPNsense's own system domain or one with static DHCP names: Unbound then doesn't start, so CMDdy checks after adding a wildcard, takes it out again within seconds and unpicks it. Don't add overrides or static DHCP names under the domain later |
| OPNsense Dnsmasq | Yes, the domain itself included. Needs a version whose Hosts accept `*` |
| OpenWrt | Yes, the domain itself included. Kept in dnsmasq's *Addresses* list |
| Pi-hole | No: its API can't change the setting that wildcards need |
| UniFi Network | No |

The server list shows each server's host selection (*All*, *All but N*, *Only N*), and *Manual* when it has no
interval. Before v14 of the database, host selection and the schedule were shared; upgrading copies them onto
every existing server.

**Sync now** syncs one server (even a disabled one), **Sync all now** every enabled server. When you delete
a server, CMDdy asks whether to remove the records it created there first.

A failed sync sends the **Local DNS** notification event (Monitoring & Alerts > Notifications); new channels
receive it by default.

## API

`GET /api/localdns`, `PUT /api/localdns/settings` (LAN address), `POST /api/localdns/servers` (with `host_mode`,
`host_ids`, `wildcards`, `interval_seconds` and `sync_on_apply`), `PUT|DELETE /api/localdns/servers/{id}`
(`?purge=1` removes CMDdy's records first), `POST /api/localdns/test` and `POST /api/localdns/sync` (`{id}` for one
server). See `/api/openapi.json`.
