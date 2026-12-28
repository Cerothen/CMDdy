# Configuration

What CMDdy reads before its database opens: command-line options and `config.yaml`, plus where it keeps
its data and which ports it uses. Everything else is set in the web interface; see
[Application settings](settings.md).

## Command-line options

Options can be written with one or two dashes (`-datadir` or `--datadir`), and values with a space or `=`.

| Option | Meaning |
| --- | --- |
| `--config <path>` | Use this config file. No first-start file is created. |
| `--datadir <path>` | Data folder (default: `data` next to the executable). |
| `--listen <addr>` | Web interface address, overrides `listen_addr` (for example `127.0.0.1:8443` or `:9443`). |
| `--init-config <path>` | Write a new `config.yaml` with a random admin password (printed once), then exit. Used by the packages. |
| `--http-port <port>` | With `--init-config`: the default HTTP port Caddy serves hosts on (default 80). |
| `--https-port <port>` | With `--init-config`: the default HTTPS port Caddy serves hosts on (default 443). |
| `--hash-password <pw>` | Print a bcrypt hash for `password_hash` in `config.yaml`, then exit. |
| `--install-service` | Install and start CMDdy as a service (Windows service, systemd, OpenRC, launchd or FreeBSD rc.d) with the given `--datadir`, `--config` and `--listen`, then exit. Needs administrator / root rights. |
| `--uninstall-service` | Stop and remove that service, then exit. The data folder is kept. |
| `--service-user <name>` | With `--install-service` on Linux and FreeBSD: the account the service runs as (default `cmddy`, created if missing). |
| `--version` | Print the version and exit. |
| `-h`, `--help` | List the options and exit. |

Examples:

```sh
cmddy --datadir /srv/cmddy --listen 127.0.0.1:8443        # run in the foreground
cmddy --init-config /etc/cmddy/config.yaml --http-port 8080 --https-port 8443
cmddy --hash-password 'new-password'                        # then paste the hash into config.yaml
sudo cmddy --install-service --datadir /var/lib/cmddy --service-user caddyadmin
```

## Commands

Besides the options above, `cmddy` has a few commands for scripts and the shell. Each takes `--config`
and `--datadir` like the server, so it finds the same `config.yaml` and data folder.

| Command | What it does |
| --- | --- |
| `cmddy token create` | Create an API token and print it (shown only once). It belongs to the `config.yaml` admin unless `--user <name>` picks another account, and gets everything that account may do (plus the admin scope for admins). `--name <name>` (default `CLI`) and `--expires-days <n>` (default 0, never) are optional. It writes the database directly, so it works while CMDdy runs and before any token exists; run it as the account CMDdy runs as (for example `sudo -u cmddy`). |
| `cmddy status` | Show whether Caddy is running (PID, uptime), whether changes wait for a reload, the main ports and the Caddy binary. |
| `cmddy hosts` | List hosts with their hostnames, whether each is enabled, its health and whether it has unapplied changes. |
| `cmddy caddy start` / `stop` / `reload` | Start, stop or reload Caddy, the same as the buttons in the web interface. `reload --allow-missing` applies even when some features need plugins the Caddy build lacks (they are left out). |
| `cmddy update` | Install the newest release through the running server, which restarts itself afterwards. `--prerelease` installs the newest pre-release when it is newer. (`cmddy --update` still updates without a running server.) |

All commands except `token create` call the running server's API with an API token: pass `--token <token>`
or set `CMDDY_TOKEN`. The address comes from `listen_addr` in `config.yaml` (plain HTTP to `127.0.0.1` for
local addresses, otherwise HTTPS trusting CMDdy's local CA); override it with `--url` or `CMDDY_URL`. Add
`--json` to print the server's answer as JSON. The token's permissions apply as in the web interface (stopping
Caddy and updating need an admin token).

```sh
export CMDDY_TOKEN=$(sudo -u cmddy cmddy token create --datadir /var/lib/cmddy --name scripts)
cmddy status --datadir /var/lib/cmddy
cmddy hosts --url https://cmddy.lan:8443
cmddy caddy reload
cmddy update --prerelease
```

## config.yaml

Lookup order: `--config`, then `<datadir>/config.yaml`, then `config.yaml` next to the executable, then
`/etc/cmddy/config.yaml` or `/usr/local/etc/cmddy/config.yaml` (Linux, macOS, FreeBSD) or
`%ProgramData%\cmddy\config.yaml` (Windows).

| Key | Default | Meaning |
| --- | --- | --- |
| `username` / `password_hash` | `admin` / generated | The superuser account (bcrypt hash). |
| `listen_addr` | `:8443` | Address of the web interface. |
| `ui_tls` | `auto` | `auto`: the web interface uses HTTPS with a certificate from CMDdy's local CA (`data/ui-tls`). `off`: plain HTTP. |
| `tls_cert_file` / `tls_key_file` | empty | Use this PEM certificate and key for the web interface instead of the local CA (reloaded when changed). |
| `http_port` / `https_port` | `80` / `443` | Caddy's default main ports. Settings → Caddy → Listening ports overrides them. |
| `caddy_bin` | `caddy` | Caddy executable. If it doesn't exist and no build is selected, only the Build Center is shown. A change is read without a restart. A binary chosen in **Settings → Caddy** wins: choose **Use** on the `config.yaml caddy_bin` row to switch to this one. Don't save the file as `caddy` in the data folder: CMDdy needs a folder with that name. |
| `caddy_admin_api` | `unix/<datadir>/caddy/admin.sock` (`http://localhost:2019` where the system has no Unix sockets, e.g. Windows before 10 1803) | Caddy's admin API. It is a Unix socket only CMDdy's user can open, so other local users and processes can't reconfigure Caddy. Set an address to use TCP instead. |
| `db_path` | `<datadir>/cmddy.db` | Main SQLite database. A database from an earlier build is renamed to this on the first start. |
| `requests_db_path` | `<datadir>/requests.db` | Request history database. |
| `go_bin`, `xcaddy_bin` | `go`, `xcaddy` | Build tools (searched, or downloaded if missing). |
| `central_logs` | `false` | `true`: CMDdy's own log goes to `<datadir>/logs/cmddy/cmddy.log` with the [other log files](monitoring.md#log-files), instead of the system service log or console. Problems that stop CMDdy before its database is open, crash output and the first-start password still go to the service log. Restart CMDdy after changing it. |
| `ssh_bin`, `plink_bin` | empty (search) | System SSH clients for the tunnel. |

Everything else is set in the web interface and stored in the database. `config.yaml.example` is an annotated
copy.

## The data folder

| Path | Contents |
| --- | --- |
| `config.yaml` | Created on first start (mode 600). |
| `cmddy.db`, `requests.db` | Settings, users, statistics; request history. |
| `Caddyfile` | Bootstrap only (opens Caddy's admin API). The real configuration is kept encrypted in the database and loaded through the admin API, so its secrets are never on disk. |
| `caddy/` | Caddy's working folder, config and certificate storage. |
| `bin/`, `build/` | Caddy builds; Go, xcaddy and build caches. |
| `logs/` | [Log files](monitoring.md#log-files): `caddy/` and `cmddy/`. Off by default. |
| `history/` | Saved configurations (last 30 applies). |
| `cert-backups/` | Certificates moved aside by Re-issue. |
| `restore-backups/` | The database and files from before the last three restores of a backup. |
| `geoip/` | Downloaded GeoIP databases. |
| `fail2ban/`, `security/`, `*.basicauth` | Ban files, caddy-security data, basic auth files. |
| `health/`, `maintenance/`, `status/` | Down pages, maintenance pages, public status page. |
| `tunnel/` | SSH key (if pasted, or `id_tunnel_ed25519` made by **Set up key login**), known hosts. Readable only by CMDdy. |
| `ui-tls/` | The web interface's local CA and certificate (`ca.crt` is the one to trust). |

Back this folder up. It contains private keys, password hashes and API secrets.

## Network ports

| Port | Where | Purpose |
| --- | --- | --- |
| 8443/tcp | this machine | CMDdy web interface (HTTPS; plain HTTP is redirected) |
| 80, 443/tcp (+443/udp for HTTP/3) | this machine | Caddy, serving your sites (Settings → Caddy → Listening ports; 10080/10443 on OPNsense until Web Ports is on) |
| 2019/tcp | localhost only | Caddy admin API, never forwarded (a Unix socket instead of a port wherever the system supports it) |
| 37583/tcp | SSH server, loopback only | Tunnel health check (configurable) |
