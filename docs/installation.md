# Installation

How to install CMDdy on each supported system, build it from source, and upgrade it. After installing,
continue with [Getting started](getting-started.md). Command-line options and `config.yaml` are in
[Configuration](configuration.md).

## Supported systems

| System | CPU | Download | Notes |
| --- | --- | --- | --- |
| Windows 10 / 11, Windows Server 2016 or newer | x64 (amd64) | `cmddy-windows.zip` | Tested |
| Windows 11 on ARM | arm64 | build from source | **Experimental**: built by `build.sh`, not run in testing |
| Linux (any modern distribution, systemd or OpenRC) | x86-64, arm64 | `cmddy-linux.tar.gz` | Tested |
| Debian 11+ / Ubuntu 22.04+ / Raspberry Pi OS (64-bit) | amd64, arm64 | `cmddy-debian-amd64.deb`, `cmddy-debian-arm64.deb` | Installed and removed in testing |
| Fedora, RHEL / Rocky / AlmaLinux 9+, openSUSE | x86_64, aarch64 | `cmddy-<version>-1.x86_64.rpm` (built by `build.sh`) | Installed in testing (Fedora) |
| Arch Linux, Manjaro, EndeavourOS | x86_64, aarch64 | `cmddy-<version>-1-x86_64.pkg.tar.zst` (built by `build.sh`) | Installed and removed in testing |
| Alpine Linux 3.17+ (OpenRC) | x86_64, aarch64 | `cmddy_<version>-r1_x86_64.apk` (built by `build.sh`) | Installed and removed in testing |
| Docker / Podman | amd64, arm64 | `Dockerfile`, `packaging/docker/compose.yaml` | Image built and run in testing |
| Flatpak (per-user desktop install) | x86_64, aarch64 | `packaging/flatpak/` (built by `build.sh` with flatpak-builder) | **Experimental**: manifest checked, not built in testing |
| OpenWrt 21.02+ / GL.iNet firmware (opkg) | aarch64, armv7, x86_64 | `cmddy_<version>_openwrt-<cpu>.ipk` | **Experimental**: x86_64 installed and removed in testing (OpenWrt 24.10), not yet run on a router |
| OpenWrt 25.12+ (apk) | aarch64, armv7, x86_64 | `cmddy_<version>_openwrt-<cpu>.apk` | **Experimental**: x86_64 installed and removed in testing (OpenWrt 25.12), not yet run on a router |
| OPNsense 26.7+ (FreeBSD 15) / 25.7 and 26.1 (FreeBSD 14) | amd64 | `cmddy-opnsense-amd64.pkg` / `cmddy-opnsense-fbsd14-amd64.pkg` | **Experimental**: package format checked, not yet run on OPNsense |
| macOS 12 or newer | Apple silicon (arm64) | build from source | **Experimental**: not regularly tested |

CMDdy has no runtime dependencies. The Build Center needs internet access the first time to download
Go, xcaddy and the Caddy source.

The downloads contain the program, the source code, an example configuration and the README. They contain
**no data folder**: it is created on the first start.

## Windows

1. **Extract** `cmddy-windows.zip` to a folder you control, for example `C:\CMDdy`. Avoid
   `C:\Program Files`, because CMDdy writes its data folder next to the program.
2. **Run it once from a terminal** so you can see the first-start password. Open PowerShell in that folder and
   run:
   ```powershell
   .\cmddy.exe
   ```
   Windows SmartScreen may warn that the app is unrecognized, because the executable isn't code-signed. Choose
   **More info → Run anyway**.
3. **Note the password** printed in the box (user `admin`). It is shown only once. See [First start](getting-started.md#1-start-cmddy-and-sign-in).
4. **Allow the firewall prompts.** Windows Defender Firewall asks the first time CMDdy (port 8443) and
   Caddy (ports 80/443) listen. Allow at least private networks.
5. **Open** <https://localhost:8443> (or `https://<this-pc>:8443` from another device) and sign in.
6. **Build Caddy:** if no Caddy executable is configured, only the Build Center is shown. Press **Build Caddy**.
   Go and xcaddy are downloaded into `data\build` if needed, and the new Caddy is selected and started. You can
   also point `caddy_bin` in `config.yaml` at an existing `caddy.exe`.

**Run as a Windows service** (starts with Windows, restarted if it stops). From an administrator PowerShell in
the program's folder:

```powershell
.\cmddy.exe --install-service      # uses .\data; add --datadir / --config / --listen to change them
.\cmddy.exe --uninstall-service    # stops and removes the service; the data folder is kept
```

If there is no `config.yaml` yet, `--install-service` creates one and prints the admin password in the
terminal, because a service has no window. The service is named `cmddy` (shown as "CMDdy" in Services), runs as
LocalSystem and writes its log to `data\logs\cmddy\cmddy.log`. Stop or start it with `sc stop cmddy` / `sc start cmddy`.

**SSH tunnel on Windows:** the built-in client needs nothing extra. To use PuTTY instead, put `plink.exe` in the
data folder (or set `plink_bin`). The Windows OpenSSH client also works.

## Linux

1. **Extract** the archive and pick the binary for your CPU: `cmddy-linux-amd64` (most PCs and servers)
   or `cmddy-linux-arm64` (Raspberry Pi 4/5 with a 64-bit OS, ARM servers).
   ```sh
   tar -xzf cmddy-linux.tar.gz
   cd cmddy
   chmod +x cmddy-linux-amd64
   ```
2. **Try it out:**
   ```sh
   ./cmddy-linux-amd64 --datadir ./data
   ```
   Note the admin password printed on the first start, then open `https://<server>:8443`.
3. **Ports 80 and 443** need permission on Linux. Either use the systemd unit below (recommended), run as root, or
   grant the capability to each Caddy build:
   ```sh
   sudo setcap cap_net_bind_service=+ep data/bin/caddy_*
   ```
4. **Firewall:** open the ports you use, for example `sudo ufw allow 80,443/tcp`. Open 8443 only to your LAN or
   VPN (see [Security recommendations](security.md#what-you-should-do)).

**Install a package (recommended).** Every package installs the same layout, creates the `cmddy` service
account, writes `/etc/cmddy/config.yaml` with a random admin password (printed once during the install), gives
the account the data folder `/var/lib/cmddy` (mode 700), and installs a service that lets Caddy bind ports 80
and 443 without root.

| Distribution | Install | Service |
| --- | --- | --- |
| Debian, Ubuntu, Raspberry Pi OS | `sudo apt install ./cmddy-debian-amd64.deb` (or `-arm64`) | systemd, enabled and started |
| Fedora, RHEL, Rocky, AlmaLinux | `sudo dnf install --nogpgcheck ./cmddy-<version>-1.x86_64.rpm` | systemd, enabled and started |
| openSUSE | `sudo zypper install --allow-unsigned-rpm ./cmddy-<version>-1.x86_64.rpm` | systemd, enabled and started |
| Arch Linux and derivatives | `sudo pacman -U ./cmddy-<version>-1-x86_64.pkg.tar.zst` | systemd; start it with `sudo systemctl enable --now cmddy` (Arch packages never start services themselves) |
| Alpine | `sudo apk add --allow-untrusted ./cmddy_<version>-r1_x86_64.apk` | OpenRC (`/etc/init.d/cmddy`), added to the default runlevel and started |

The packages are not signed, hence `--nogpgcheck`, `--allow-unsigned-rpm` and `--allow-untrusted`.

Where the files go:

| | Debian / Ubuntu | RPM, Arch | Alpine | OPNsense |
| --- | --- | --- | --- | --- |
| Program | `/bin/cmddy` | `/usr/bin/cmddy` | `/usr/bin/cmddy` | `/usr/local/bin/cmddy` |
| Config | `/etc/cmddy/config.yaml` (root:cmddy 640) | same | same | `/usr/local/etc/cmddy/config.yaml` |
| Data | `/var/lib/cmddy` (cmddy 700) | same | same | `/var/db/cmddy` |
| Service | `/lib/systemd/system/cmddy.service` | `/usr/lib/systemd/system/cmddy.service`, account from `/usr/lib/sysusers.d/cmddy.conf` | `/etc/init.d/cmddy`, settings in `/etc/conf.d/cmddy` | `/usr/local/etc/rc.d/cmddy` |
| Logs | `journalctl -u cmddy` | `journalctl -u cmddy` | `/var/log/cmddy/cmddy.log` (rotated by logrotate) | `/var/log/cmddy/cmddy.log` |
| Docs and licenses | `/usr/share/doc/cmddy` | `/usr/share/doc/cmddy`, `/usr/share/licenses/cmddy` | same as RPM | `/usr/local/share/doc/cmddy` |

How ports 80 and 443 are allowed: the systemd units set `AmbientCapabilities=CAP_NET_BIND_SERVICE` and the
OpenRC script sets `capabilities="^cap_net_bind_service"`. The capability is inherited by Caddy, which CMDdy
starts, so every Caddy build (including those from the Build Center) can bind the ports while running as
`cmddy`. If data was copied into the data folder by hand, the install hands it to the `cmddy` account.

Removing the package (`apt remove`, `dnf remove`, `pacman -R`, `apk del`) stops the service and keeps the config,
the data and the account, so hosts and certificates are never lost. Delete `/etc/cmddy` and `/var/lib/cmddy` by
hand if you no longer need them. See `/usr/share/doc/cmddy/README-linux.md`.

**Any other distribution: install as a service with one command:**

```sh
sudo cp cmddy-linux-amd64 /usr/local/bin/cmddy
sudo cmddy --install-service --datadir /var/lib/cmddy --config /etc/cmddy/config.yaml
sudo cmddy --uninstall-service      # later, to remove it (the data folder is kept)
```

`--install-service` creates the `cmddy` account (change it with `--service-user`), gives it the data folder,
writes `/etc/systemd/system/cmddy.service` (or `/etc/init.d/cmddy` on OpenRC systems), and enables and starts
it. If there is no `config.yaml` yet it creates one and prints the admin password. `cmddy.service` in the
archive is the same systemd unit for installing by hand.

If your distribution's own `caddy` service is running, stop and disable it first
(`sudo systemctl disable --now caddy`), because CMDdy runs Caddy itself.

**SSH tunnel on Linux:** the built-in client needs nothing extra. For the system client, install OpenSSH
(`openssh-client`).

## Docker

The image contains CMDdy and a stock Caddy (from the official `caddy:2-alpine` image) and runs as the
unprivileged `cmddy` account (uid 1000). Everything is stored in the `/data` volume.

Released images are published to GitHub Packages for amd64 and arm64:

```sh
docker pull ghcr.io/cerothen/cmddy:beta        # newest pre-release; :latest is the newest release
```

To build it yourself:

```sh
docker build -t cmddy .                                          # or: VERSION=… ./build.sh
docker compose -f packaging/docker/compose.yaml up -d --build    # the example compose file
docker compose -f packaging/docker/compose.yaml logs cmddy       # shows the first admin password
```

Example `compose.yaml` (also in `packaging/docker/compose.yaml`):

```yaml
services:
  cmddy:
    image: cmddy:latest
    build: .
    restart: unless-stopped
    ports:
      - "8443:8443"      # web UI (keep it on your LAN or behind a VPN)
      - "80:80"          # sites served by Caddy
      - "443:443"
      - "443:443/udp"    # HTTP/3
    sysctls:
      - net.ipv4.ip_unprivileged_port_start=0   # lets the unprivileged account bind 80/443
    environment:
      TZ: America/Toronto
      # CMDDY_ADMIN_PASSWORD: change-me        # otherwise a random password is printed in the log
    volumes:
      - cmddy-data:/data
      - cmddy-logs:/data/logs                    # log files, for other containers to read
volumes:
  cmddy-logs:
  cmddy-data:
```

| Environment variable | Meaning |
| --- | --- |
| `CMDDY_ADMIN_PASSWORD` | Admin password for a new `/data/config.yaml` (default: random, printed once in the log). |
| `CMDDY_HTTP_PORT`, `CMDDY_HTTPS_PORT` | Caddy's default ports for a new config (default 80 and 443). |
| `TZ` | Time zone for logs and schedules. |

The entrypoint starts as root only to give `/data` to the `cmddy` account, then drops to it. To bundle a Caddy
with plugins, build with `--build-arg CADDY_IMAGE=<your caddy image>`, or build one in the Build Center (it is
saved in `/data`). Add `network_mode: host` instead of `ports:` if Caddy must see the real client addresses of
other containers or reach services on the host. A health check calls the web interface every 30 seconds.

`/data/logs` is a volume of its own so that another container can mount the [log files](monitoring.md#log-files)
read-only (`cmddy-logs:/var/log/cmddy:ro`) without seeing CMDdy's database and keys. With a folder instead of a
volume (`./data:/data`), mount `./data/logs` in the other container; no second volume is needed. See
[CrowdSec](threat-blocking.md#let-crowdsec-read-the-access-log).

## Flatpak

> **Experimental.** The manifest has been checked but the bundle has not been built and run in testing.

For running CMDdy as yourself on a desktop. `build.sh` builds `cmddy-<version>-x86_64.flatpak` when
`flatpak-builder` and the `org.freedesktop.Platform//24.08` runtime are installed:

```sh
flatpak install --user ./cmddy-<version>-x86_64.flatpak
flatpak run io.github.cerothen.CMDdy --open     # starts CMDdy and opens the web UI (also the menu entry)
flatpak run io.github.cerothen.CMDdy            # runs it in the terminal
```

The data and config are in `~/.var/app/io.github.cerothen.CMDdy/data/cmddy`, and the first admin password
is saved there in `first-start.txt`. A sandboxed user can't bind ports below 1024, so Caddy serves hosts on
**10080 (HTTP) and 10443 (HTTPS)**; forward 80 and 443 to them on your router.

## macOS (experimental)

No macOS binary is included in the downloads. Build one with Go (see [Building from source](#building-from-source)):

```sh
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o cmddy .
xattr -d com.apple.quarantine cmddy 2>/dev/null || true
./cmddy --datadir ./data
```

Allow incoming connections when macOS asks. To start it automatically, run
`sudo ./cmddy --install-service --datadir "$PWD/data"` (a LaunchDaemon that starts at boot and runs as the data
folder's owner), or without `sudo` for a LaunchAgent that runs while you are signed in. Remove it with
`--uninstall-service`. Or create a LaunchAgent by hand at `~/Library/LaunchAgents/local.cmddy.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>local.cmddy</string>
  <key>ProgramArguments</key><array>
    <string>/Users/YOU/cmddy/cmddy</string>
    <string>--datadir</string><string>/Users/YOU/cmddy/data</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Users/YOU/cmddy/cmddy.log</string>
  <key>StandardErrorPath</key><string>/Users/YOU/cmddy/cmddy.log</string>
</dict></plist>
```

Then run `launchctl load ~/Library/LaunchAgents/local.cmddy.plist`. The first-start password is written
to the log file.

## OPNsense

> **Experimental.** The package format has been checked but it has not yet been run on OPNsense.

```sh
pkg add ./cmddy-opnsense-amd64.pkg
```

On OPNsense 25.7 and 26.1 (FreeBSD 14) use `cmddy-opnsense-fbsd14-amd64.pkg` instead; `pkg` refuses a package built for another FreeBSD version.

Run it as root on the firewall (console option 8 or SSH). Because OPNsense itself uses ports 80 and 443, the package
sets Caddy's ports to **10080 (HTTP) and 10443 (HTTPS)** in `/usr/local/etc/cmddy/config.yaml`; change them later in
Settings → Caddy. It creates the `cmddy` account, the data folder `/var/db/cmddy` and the log
`/var/log/cmddy/cmddy.log` (or `/var/db/cmddy/log/cmddy.log` when `/var/log` is full), starts the service and starts it at boot. It also adds `configctl cmddy
start|stop|restart|status`, a Monit check that restarts CMDdy if it stops (turn on **Services → Monit**), and
a **Services → CMDdy (Caddy)** page in the OPNsense menu with the service status, statistics, service controls and
an **Open CMDdy** button. A **CMDdy (Caddy)** widget can be added to the Lobby dashboard, and CMDdy is listed with the other services there and under System →
Diagnostics → Services. The web interface is on port 10440: allow it from your LAN only. To serve sites to the internet, turn on **Web Ports** on that page: Caddy
gets ports 80 and 443, the OPNsense web GUI moves to another port (7443 by default) and still opens at the firewall's
LAN address, and the firewall rules for ports 80 and 443 (no others) can be added for you. `pkg delete cmddy` keeps the config and
data. Details: `/usr/local/share/doc/cmddy/README-opnsense.md`.

On plain FreeBSD, `cmddy --install-service` writes an rc.d script that does the same.

## OpenWrt and GL.iNet

> **Experimental.** The x86_64 packages are installed and removed on OpenWrt 24.10 and 25.12 in testing; they
> have not yet been run on a router.

GL.iNet firmware is OpenWrt, so the same packages cover both. Pick the package for the router's CPU family,
shown as `DISTRIB_ARCH` in `/etc/openwrt_release` (GL.iNet: **System → Overview** or SSH):

| `DISTRIB_ARCH` starts with | Package | Example routers |
| --- | --- | --- |
| `aarch64_` | `openwrt-aarch64` | GL.iNet Flint 2, Beryl AX, Slate AX, Brume 2; Raspberry Pi 3/4/5; most Wi-Fi 6/7 routers |
| `arm_cortex-a` | `openwrt-armv7` | Turris Omnia, Linksys WRT3200ACM, IPQ40xx routers |
| `x86_64` | `openwrt-x86_64` | PCs and virtual machines |

The package refuses to install on a router whose CPU doesn't match. There is no MIPS package (`mips_` and
`mipsel_` routers such as MT7621 or QCA9531 models, including the GL.iNet MT1300, AR300M and AR750S): the
SQLite library CMDdy uses doesn't support MIPS, and those routers rarely have the memory anyway. Copy the package to the router (`scp -O`) and run, as
root over SSH:

```sh
opkg install /tmp/cmddy_<version>_openwrt-aarch64.ipk                     # OpenWrt 24.10 and earlier, GL.iNet
apk add --allow-untrusted /tmp/cmddy_<version>_openwrt-aarch64.apk        # OpenWrt 25.12 and later
```

The package creates the `cmddy` account and a first `/etc/cmddy/config.yaml` (the admin password is printed
once), then starts the procd service and enables it at boot. As on OPNsense, the router's own web interface keeps
80 and 443, so the **web interface is on port 10440** and Caddy serves hosts on **10080 (HTTP) and 10443 (HTTPS)**;
change Caddy's ports later in Settings → Caddy. Allow 10440 from your LAN only. To serve sites to the internet,
add firewall port forwards from WAN 80/443 to the router's 10080/10443 (Network → Firewall → Port Forwards).
CMDdy doesn't change firewall rules.

Service settings are in UCI (`/etc/config/cmddy`, kept on upgrade):

```sh
uci set cmddy.main.datadir=/mnt/sda1/cmddy && uci commit cmddy   # data on a USB drive
/etc/init.d/cmddy restart                                        # or start | stop | enable | disable
logread -e cmddy                                                 # log
```

The data folder (default `/opt/cmddy`) must be on flash or USB storage, never under `/tmp` or `/var`, which are
RAM on OpenWrt. When moving it, copy the old folder over and `chown -R cmddy:cmddy` it.

**Router resources are tight.** CMDdy is a single static program of about 40 MB, and the Caddy it downloads on
first start is about as big again, so plan on 100 MB of free storage and at least 256 MB of RAM (512 MB or more
is comfortable). Routers with 16 or 32 MB of flash need a USB drive set up as
[extroot](https://openwrt.org/docs/guide-user/additional-software/extroot_configuration), and request history
writes wear flash, so a USB drive for the data folder is a good idea on any router. The Build Center can't build Caddy on the router (no Go
toolchain and too little memory): use the official Caddy download, or upload a Caddy built elsewhere (for ARMv7
with `GOARM=7`). ARMv7 routers without a VFP unit (some older Broadcom
BCM4708/BCM53xx models) can't run it.

`opkg remove cmddy` or `apk del cmddy` stops the service and keeps the config and data. CMDdy doesn't update
itself on OpenWrt: install the new package from the release the same way.

## Building from source

You need [Go](https://go.dev/dl/) 1.24 or newer. The module asks for a newer toolchain, which Go downloads
automatically with the default `GOTOOLCHAIN=auto`. No C compiler is needed.

```sh
./build.sh                 # executables, .deb, .rpm, Arch, Alpine, OpenWrt and OPNsense packages, Docker image, Flatpak
VERSION=2026.11.30 ./build.sh
DOCKER=0 FLATPAK=0 ./build.sh                          # skip the Docker image and the Flatpak
DOCKER_PLATFORMS=linux/amd64,linux/arm64 ./build.sh   # multi-arch image with docker buildx
# or only this machine:
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o cmddy .
```

On Windows (PowerShell):

```powershell
$env:CGO_ENABLED = "0"; go build -trimpath -ldflags "-s -w" -o cmddy.exe .
```

The packages are written by Go programs, so no `dpkg-deb`, `rpmbuild`, `makepkg`, `abuild` or FreeBSD machine
is needed: `packaging/mkpkg` makes the Debian and OPNsense packages, and `packaging/linuxpkg` makes the RPM,
Arch and Alpine packages from `packaging/linux/nfpm.yaml`, and the OpenWrt `.ipk` and `.apk` from
`packaging/openwrt/nfpm.yaml`, with [nfpm](https://nfpm.goreleaser.com) (its own Go
module, so it isn't part of CMDdy's dependencies). The Docker image needs Docker, and the Flatpak needs
`flatpak-builder`; `build.sh` skips them when those are not installed.

To regenerate the third-party notices after changing dependencies, run
`./packaging/gen-third-party.sh > THIRD_PARTY_LICENSES.md`. To change the translations, edit
`frontend/i18n/translations.psv` and run `go run ./frontend/i18n`.

## Upgrading

1. Download a full backup first: **Settings → History & backup → Full backup**. (Packages: `apt`, `dnf`,
   `pacman`, `apk` and `opkg` upgrades keep the config and data and restart the service.)
2. Stop CMDdy, replace the executable (keep the `data` folder), and start it again.
3. The database upgrades itself on start. Changes only add columns and never remove data.
4. Read the [change log](../CHANGELOG.md). Some updates ask for one **Apply** to bring the running Caddy configuration up to date.
