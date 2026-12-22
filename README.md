# CMDdy

[![CI](https://github.com/Cerothen/CMDdy/actions/workflows/ci.yml/badge.svg)](https://github.com/Cerothen/CMDdy/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Cerothen/CMDdy/actions/workflows/codeql.yml/badge.svg)](https://github.com/Cerothen/CMDdy/actions/workflows/codeql.yml)
![Status: beta](https://img.shields.io/badge/status-beta-orange)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

> **Beta software.** CMDdy is young and has not had an independent security review. It holds certificate keys,
> DNS API tokens and admin sign-ins, so keep its web interface off the public internet, keep backups private,
> and check the [feature status](docs/features.md#project-status) before you rely on a feature. Report security issues privately
> as described in [SECURITY.md](SECURITY.md).

CMDdy is a self-hosted web app that runs, configures and watches the [Caddy](https://caddyserver.com)
web server for you. You manage reverse-proxy hosts, certificates, access control, threat blocking, health checks
and statistics in a browser. CMDdy writes the Caddyfile, checks it with Caddy before every change, and
keeps Caddy running.

> **CMDdy is not a web server or a reverse proxy.** It never handles your visitors' traffic itself. It is an
> **advanced Caddyfile generator and Caddy server supervisor**:
>
> - it **builds** the Caddy server binary with the standard Caddy tooling (Go and `xcaddy`), with the plugins
>   you choose;
> - it **generates** the Caddy configuration (a plain, readable Caddyfile) and has Caddy validate it before use;
> - it **runs, monitors and manages** the Caddy process: reloads, crash restarts, rollbacks, logs and statistics.
>
> Caddy does the serving and proxying. Because the output is an ordinary Caddyfile, you can also use CMDdy only
> to generate a Caddyfile and run that file **fully standalone** with a Caddy you got somewhere else (a
> distribution package, caddyserver.com or a Docker image), as long as it has the plugins the file uses. See
> [Using the Caddyfile without CMDdy](docs/standalone-caddyfile.md).

**Documentation:** the full help is in [docs/index.md](docs/index.md), and is also built into the app (the
**Help** page in the sidebar).

It is a single executable with the web interface built in. It needs no database server and no C compiler,
and it keeps everything it stores in one data folder. Packages are available for Debian/Ubuntu, Fedora/RHEL,
openSUSE, Arch Linux, Alpine, OpenWrt / GL.iNet and OPNsense, plus a Docker image and a Flatpak.

The interface is available in English, French, German, Italian, Spanish, Dutch, Polish, Russian, Chinese,
Japanese, Korean and Hindi.

> **Not affiliated with the Caddy project.** CMDdy is an independent tool that uses Caddy. See
> [Third-party software and legal notices](docs/legal.md).

## Key features

- **Sites & Routes:** reverse proxy, static, custom and Layer 4 (TCP/UDP) hosts, path routes, load balancing,
  about 50 app templates, and import from a Caddyfile or Nginx Proxy Manager.
- **Safe changes:** one Apply with a Caddyfile diff, validated by Caddy first and rolled back if rejected;
  configuration history and full backups.
- **Certificates & TLS:** ACME (Let's Encrypt, ZeroSSL), DNS-01 with 31 providers, wildcards and a local CA.
- **Access control:** LAN only, IP lists, GeoIP, basic auth, forward auth (Authentik, Authelia and others),
  caddy-security and rate limits.
- **Threat blocking:** a built-in fail2ban-style engine, CrowdSec and a web application firewall (Coraza with
  the OWASP Core Rule Set).
- **Monitoring & Alerts:** health checks, down and maintenance pages, a public status page, live traffic,
  per-host statistics, request history and notifications to many channels.
- **Build Center:** builds Caddy with the plugins you pick, and flags features the running Caddy can't do.
- **Tunnels:** serve sites without a public IP through your own server, over SSH, WireGuard or a WebSocket, keeping
  each visitor's real address.
- **Users and sign-in:** roles and groups, two-factor sign-in, passkeys, OIDC and SAML single sign-on, and a
  REST API with personal tokens.

The full list, with the status of each area, is in [Features](docs/features.md).

## Screenshots

| | |
| --- | --- |
| ![Dashboard with live traffic and backend health](docs/screenshots/dashboard.png) | ![Sites & Routes](docs/screenshots/sites.png) |
| **Dashboard:** Caddy status, live traffic, backend health | **Sites & Routes:** every host, its badges and traffic |
| ![Host editor, Threat Blocking tab](docs/screenshots/host-editor.png) | ![Certificates & TLS](docs/screenshots/certificates-tls.png) |
| **Host editor:** the same categories as the app pages | **Certificates & TLS:** ACME, Let's Encrypt profile, DNS-01 |

More screenshots are in [Features](docs/features.md#screenshots).

## Quick install

Downloads are on the [releases page](https://github.com/Cerothen/CMDdy/releases). The first start prints an
`admin` password once; then open `https://<this machine>:8443` and sign in.

```sh
# Docker (amd64, arm64)
docker pull ghcr.io/cerothen/cmddy:beta

# Debian, Ubuntu, Raspberry Pi OS (systemd service, password printed during install)
sudo apt install ./cmddy-debian-amd64.deb

# Any Linux: try it in the foreground
./cmddy-linux-amd64 --datadir ./data
```

On Windows, extract `cmddy-windows.zip` to a folder such as `C:\CMDdy` and run `.\cmddy.exe` from PowerShell.
RPM, Arch, Alpine, Flatpak, macOS, OpenWrt / GL.iNet, OPNsense, the Windows service and building from source are covered in
[Installation](docs/installation.md). Then follow [Getting started](docs/getting-started.md).

## Documentation

The same pages are built into the app (the **Help** page in the sidebar). Start at the
[help index](docs/index.md).

| Topic | What it covers |
| --- | --- |
| [Features](docs/features.md) | Everything CMDdy can do, project status and screenshots |
| [Installation](docs/installation.md) | Supported systems, Windows, Linux packages, Docker, Flatpak, macOS, OpenWrt / GL.iNet, OPNsense, building from source, upgrading |
| [Getting started](docs/getting-started.md) | First start, the setup guide, your first site, a tour of the pages and the API |
| [Configuration](docs/configuration.md) | Command-line options, `config.yaml`, the data folder and network ports |
| [How CMDdy is designed](docs/architecture.md) | The parts of CMDdy, what happens on Apply, and where data is kept |
| [Configuration examples](docs/examples.md) | Ready-to-copy recipes for common setups |
| [Sites and hosts](docs/sites-and-hosts.md), [Routes](docs/routes.md), [Layer 4](docs/layer4.md) | Hosts, routes, listeners, upstreams and TCP/UDP proxying |
| [Templates](docs/templates.md) | Built-in and your own host and route templates |
| [Access control](docs/access-control.md) | LAN only, IP lists, basic auth, forward auth, caddy-security and rate limits |
| [Threat blocking](docs/threat-blocking.md) | fail2ban, CrowdSec, the web firewall and GeoIP |
| [Certificates and TLS](docs/certificates-tls.md), [Client certificates](docs/client-certificates.md) | ACME, DNS-01, wildcards, the local CA, storage, and client certificates (mutual TLS) |
| [Monitoring and alerts](docs/monitoring.md) | Health checks, down pages, maintenance, notifications, statistics and the status page |
| [Build Center and plugins](docs/build-center.md) | Building Caddy and handling missing plugins |
| [Importing](docs/importing.md) | Converting a Caddyfile or Nginx Proxy Manager setup |
| [Application settings](docs/settings.md) | Caddy process, ports, tunnels, the web interface, SSO and backups |
| [Dynamic DNS](docs/ddns.md), [Local DNS](docs/local-dns.md) | Keeping public and local DNS records pointing at CMDdy |
| [Users and permissions](docs/users-permissions.md) | Roles, groups, two-factor sign-in, passkeys, SSO and API tokens |
| [Using the Caddyfile without CMDdy](docs/standalone-caddyfile.md) | Running the generated Caddyfile on any Caddy |
| [Host JSON format](docs/host-json-format.md) | The portable `.host.json` export and import format |
| [CMDdy's own security](docs/security.md), [Caddy security practices](docs/caddy-security-practices.md) | How CMDdy protects itself, and what you should do |
| [Troubleshooting](docs/troubleshooting.md) | Common problems and how to fix them |
| [Third-party software and legal notices](docs/legal.md) | Included and downloaded software, data sources, disclaimers and trademarks |
| [Linux notes](README-linux.md), [Change log](CHANGELOG.md), [Security policy](SECURITY.md), [Contributing](CONTRIBUTING.md) | Other project documents |

## License

Copyright 2026 Cerothen.

CMDdy is licensed under the [Apache License, Version 2.0](LICENSE). You may use, modify and distribute
it under those terms. When you redistribute it, include `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES.md`.
Unless required by applicable law or agreed to in writing, software distributed under the License is distributed
on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for
the specific language governing permissions and limitations under the License.

Third-party components remain under their own licenses, listed in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
