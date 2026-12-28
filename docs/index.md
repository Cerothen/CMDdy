# CMDdy help

Welcome to the CMDdy help. These pages explain what CMDdy is, how it is built, and how to use each part of it.
They open in the **Help** page inside CMDdy, and they also read correctly on GitHub or in any Markdown viewer,
because every link between them is a relative link.

CMDdy's source code, releases and issue tracker are on GitHub: [github.com/Cerothen/CMDdy](https://github.com/Cerothen/CMDdy).

## What CMDdy is (and what it is not)

> **Note:** CMDdy is **not** a web server and **not** a reverse proxy. It never handles your visitors'
> traffic itself.

CMDdy is an **advanced Caddyfile generator and Caddy server supervisor**:

1. **It builds Caddy** using the standard Caddy tooling (Go and `xcaddy`), with the plugins you choose, in the
   [Build Center](build-center.md).
2. **It generates the configuration**: everything you set in the web interface is turned into a plain,
   readable Caddyfile, checked by Caddy itself (`caddy validate`) before it is used.
3. **It runs and watches Caddy**: it starts the Caddy process, reloads it when you apply changes, restarts it
   if it crashes, rolls back a configuration Caddy rejects, and collects logs and statistics from it.

[Caddy](https://caddyserver.com) is the program that actually listens on ports 80 and 443, gets certificates,
and proxies or serves your sites. CMDdy sits beside it and manages it.

Because the output is an ordinary Caddyfile, you can also use CMDdy **only as a generator**: design your sites
in CMDdy, export the Caddyfile, and run it with a Caddy you got somewhere else (a distribution package, the
official download page, or a Docker image), as long as that Caddy has the plugins the file uses. See
[Using the Caddyfile without CMDdy](standalone-caddyfile.md).

## Start here

- [Features](features.md): what CMDdy can do, the status of each area, and screenshots.
- [Installation](installation.md): supported systems, installing on each one, building from source and upgrading.
- [Getting started](getting-started.md): first sign-in, the setup guide, your first site and a tour of the pages.
- [How CMDdy is designed](architecture.md): the parts of CMDdy, what happens on Apply, and where data is kept.
- [Configuration examples](examples.md): ready-to-copy recipes for common setups.

## Using CMDdy

| Topic | What it covers |
| --- | --- |
| [Sites and hosts](sites-and-hosts.md) | Host types, listeners, upstreams, load balancing, proxy options, pending changes and Apply |
| [Routes](routes.md) | Path routes inside a host, and how they inherit the host's settings |
| [Layer 4 (TCP/UDP) hosts](layer4.md) | Raw TCP and UDP proxying with caddy-l4, matchers and transports |
| [Templates](templates.md) | Built-in app templates, your own templates, variables and the Fields reference |
| [Access control](access-control.md) | LAN only, IP lists, basic auth, forward auth, caddy-security and rate limits |
| [Threat blocking](threat-blocking.md) | fail2ban, CrowdSec, the web application firewall (Coraza) and GeoIP |
| [Certificates and TLS](certificates-tls.md) | ACME, DNS-01, wildcards, the local CA and certificate storage |
| [Client certificates](client-certificates.md) | CMDdy's own client CA: issuing and revoking certificates, and hosts that require them |
| [Monitoring and alerts](monitoring.md) | Health checks, down pages, maintenance, notifications, statistics and the status page |
| [Build Center and plugins](build-center.md) | Building Caddy, plugins, and how missing plugins are handled |
| [Importing a Caddyfile or Nginx Proxy Manager](importing.md) | What the importers convert and what they leave for you |
| [Application settings](settings.md) | Caddy process, ports, HTTPS, tunnels, the web interface, SSO and backups |
| [Dynamic DNS](ddns.md) | Keep DNS records pointing at your public IP, found by web lookups or through the tunnel |
| [Local DNS](local-dns.md) | Keep host overrides on AdGuard Home, Pi-hole, OPNsense, Technitium, UniFi and OpenWrt pointing at CMDdy |
| [Configuration](configuration.md) | Command-line options, `config.yaml`, the data folder and network ports |
| [Users and permissions](users-permissions.md) | Roles, groups, two-factor sign-in, passkeys, single sign-on and API tokens |
| [Using the Caddyfile without CMDdy](standalone-caddyfile.md) | Exporting the Caddyfile and running it on any Caddy |
| [Host JSON format](host-json-format.md) | The portable `.host.json` format for exporting and importing hosts |
| [Map of the interface](ui-map.md) | Every page, tab, section and setting in one tree |
| [Using the Help page](help-viewer.md) | How this viewer works, linking to a page, and adding your own documents |

## Security

- [CMDdy's own security](security.md): how CMDdy protects itself, its data and your secrets.
- [Caddy security practices](caddy-security-practices.md): good habits for any Caddy server, and where to set
  each one in CMDdy.

## When something goes wrong

- [Troubleshooting](troubleshooting.md): common problems and how to fix them.

## Other documents

- [README](../README.md): a short overview of CMDdy with links to these pages.
- [Third-party software and legal notices](legal.md): included and downloaded software, data sources,
  disclaimers and trademarks.
- [Linux notes](../README-linux.md): Linux packages and services.
- [Change log](../CHANGELOG.md): what changed in each update.
