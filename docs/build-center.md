# Build Center and plugins

Caddy's plugins are compiled into the executable; there is no "plugin folder". To add a plugin you build a new
Caddy. The **Build Center** does that for you with the standard Caddy tooling:
[`xcaddy`](https://github.com/caddyserver/xcaddy) and the Go toolchain.

![Build Center](screenshots/build-center.png)

## Building

1. In **Plugin modules (xcaddy)**, tick the plugins you want from the quick picks. Each shows whether the
   running Caddy already has it.
2. To add any other plugin (admins only: its code runs when Caddy is built), enter its **Go module path** (for example `github.com/caddy-dns/cloudflare`) and
   optionally a **version**, then **Add module**.
3. Press **Build Caddy**. A dialog asks whether to use the new build as soon as it finishes: **Build and Apply**
   switches to it and restarts a running Caddy on it; **Build Only** keeps the current binary and offers the switch
   when the build is done. If the enabled plugins lack one that a feature you use needs (and the Caddy in use has),
   the dialog lists those features: applying the build disables them automatically (the settings are kept).
   Progress shows in the build notification (on every page); **Show log** opens the live build log, where
   **Cancel build** stops it.

If Go or xcaddy are missing, they are downloaded into `data/build`. The Go download is checked against the Go
checksum database before use. Builds are stored in `data/bin` and listed in **Settings → Caddy** (the
**Choose binary** button on **Current Caddy binary** jumps there), together with uploaded and downloaded
binaries. There you can **switch** between them, list each one's **Modules**, **Download** one to your computer
(administrators, in the row's ⋯ menu), and delete old ones (also in bulk). If a new build fails to start, CMDdy rolls back to the previous one automatically.

**Without building:** **Get from caddyserver.com** opens [Caddy's download page](https://caddyserver.com/download) with
the plugins you selected ticked, as far as the page offers them. Pick your platform, download the file there and upload
it in CMDdy. CMDdy doesn't fetch it by itself because Caddy's maintainers keep that service for people using the page.

**When a build fails**, the notification and the build log (first and last lines) say why. When two plugins need
different versions of the same library, both are named: turn one of them off and build again. This only shows once
Caddy is compiled, so CMDdy can't warn before the build. Other reasons it recognises: a full disk, too little memory,
no internet connection, and a plugin or version that doesn't exist. Otherwise the last error lines are shown.

**Low-memory hosts:** when a build fails because the compiler ran out of memory (killed by the OOM killer, or any
failure on a host with less than 2 GB of RAM), CMDdy tries once more in low-memory mode: one CPU (`GOMAXPROCS=1`),
`GOGC=20`, a `GOMEMLIMIT` of the total RAM (or a lower cgroup limit) minus about 28% headroom, lowered to the free
RAM when less is free and never below 180 MiB, one package at a time (`-p=1`) and no inlining. The build log and
the build notification show the switch with the total and free RAM and the limit used. When that also fails, the
log shows the RAM figures, and on hosts with 512 MB or less a tip to add swap. Port tunnel agent builds use the
same retry.

The result is an ordinary Caddy executable. You can copy it and run it anywhere with the same operating system
and CPU.

## Supported plugins

| Plugin | Adds |
| --- | --- |
| [caddy-l4](https://github.com/mholt/caddy-l4) | [Layer 4](layer4.md) TCP/UDP hosts and protocol matchers |
| [caddy-maxmind-geolocation](https://github.com/porech/caddy-maxmind-geolocation) | Country filters ([GeoIP](threat-blocking.md#geoip-country-filters)) |
| [caddy-fail2ban](https://github.com/Javex/caddy-fail2ban) | [fail2ban](threat-blocking.md#fail2ban) ban files |
| [caddy-crowdsec-bouncer](https://github.com/hslatman/caddy-crowdsec-bouncer) (HTTP, Layer 4, AppSec) | [CrowdSec](threat-blocking.md#crowdsec) |
| [coraza-caddy](https://github.com/corazawaf/coraza-caddy) | The [web application firewall](threat-blocking.md#web-firewall-coraza-waf) |
| [caddy-security](https://github.com/greenpau/caddy-security) | Sign-in portals and policies ([caddy-security](access-control.md#caddy-security)) |
| [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit) | [Rate limits](access-control.md#rate-limits) |
| [caddy-remote-host](https://github.com/muety/caddy-remote-host) | Hostname rules in [IP access lists](access-control.md#ip-access-lists) |
| `caddy-dns/…` (31 providers, from Cloudflare and Route 53 to RFC 2136) | [DNS-01](certificates-tls.md#dns-01) and wildcard certificates |

## How CMDdy knows what a Caddy can do

CMDdy runs `caddy list-modules` on the selected executable and checks for each plugin's modules. This works for
any Caddy, including one you built or downloaded yourself.

## Missing plugins

When the running Caddy lacks a plugin:

- **In the interface**, options that need it are disabled, and a **Needs …** badge appears in the title of
  the section or next to the option. Its tooltip names the module and links to the Build Center. Tabs whose
  feature needs the plugin carry a marker dot. Options that are **already on** stay editable, so you can turn
  them off.
- **In the Caddyfile**, features that need it are left out with a `# WARNING: … skipped` comment, so Apply never
  fails because of a missing plugin.
- **On Apply**, the missing plugins are listed with **Build a Caddy with them** and **Apply without those
  features**. Your settings are kept and come back once a Caddy with the plugins runs.
- **On the dashboard**, a warning stays until the plugins are available.

## Related

- [How CMDdy is designed](architecture.md) · [Using the Caddyfile without CMDdy](standalone-caddyfile.md)
