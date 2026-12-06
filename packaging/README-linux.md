# Running CMDdy on Linux

Pick the binary for your CPU: `cmddy-linux-amd64` (most PCs and servers) or
`cmddy-linux-arm64` (Raspberry Pi 4/5 with a 64-bit OS, ARM servers).

## Quick start (try it out)

```sh
chmod +x cmddy-linux-amd64
./cmddy-linux-amd64 --datadir ./data
```

On the first start, when there is no config.yaml (and no `--config`), CMDdy creates
`data/config.yaml` with the user `admin` and a random password, and prints that password once in
the terminal. Only its hash is saved. Open `https://<server>:8443` and sign in with it. To set your
own password later, run `./cmddy-linux-amd64 --hash-password 'new-password'` and paste
the hash into `data/config.yaml`.

If there is no Caddy binary yet, only the **Build Center** is shown. Press **Build Caddy**:
Go and xcaddy are downloaded into `data/build` if they are missing, a Caddy for the same
OS and CPU as CMDdy is built into `data/bin`, and Caddy starts.

Ports 80 and 443 need extra permission on Linux. Either run as root, or give Caddy the
capability (repeat after each new build):

```sh
sudo setcap cap_net_bind_service=+ep data/bin/caddy_*
```

## As a service (recommended)

Install the package for your distribution. Each one installs the program, creates the `cmddy`
service account, writes `/etc/cmddy/config.yaml` with a random admin password (printed once during
the install), gives the account the data folder `/var/lib/cmddy`, and installs a service that lets
Caddy bind ports 80 and 443 without root:

```sh
sudo apt install ./cmddy-debian-amd64.deb                         # Debian, Ubuntu, Raspberry Pi OS
sudo dnf install --nogpgcheck ./cmddy-<version>-1.x86_64.rpm      # Fedora, RHEL, Rocky, AlmaLinux
sudo zypper install --allow-unsigned-rpm ./cmddy-<version>-1.x86_64.rpm   # openSUSE
sudo pacman -U ./cmddy-<version>-1-x86_64.pkg.tar.zst             # Arch (then: sudo systemctl enable --now cmddy)
sudo apk add --allow-untrusted ./cmddy_<version>-r1_x86_64.apk     # Alpine (OpenRC)
```

| | Debian / Ubuntu | RPM, Arch | Alpine |
| --- | --- | --- | --- |
| Program | `/bin/cmddy` | `/usr/bin/cmddy` | `/usr/bin/cmddy` |
| Config | `/etc/cmddy/config.yaml` | same | same |
| Data | `/var/lib/cmddy` | same | same |
| Service | `/lib/systemd/system/cmddy.service` | `/usr/lib/systemd/system/cmddy.service` | `/etc/init.d/cmddy`, `/etc/conf.d/cmddy` |
| Logs | `journalctl -u cmddy -f` | `journalctl -u cmddy -f` | `/var/log/cmddy/cmddy.log` |

Removing a package keeps the config, the data and the account.

On other distributions, one command installs the service (systemd or OpenRC):

```sh
sudo cp cmddy-linux-amd64 /usr/local/bin/cmddy
sudo cmddy --install-service --datadir /var/lib/cmddy   # prints the admin password if it makes config.yaml
journalctl -u cmddy -f
sudo cmddy --uninstall-service                          # to remove it later (data is kept)
```

Updates from the web UI: the .deb, .rpm and Arch packages include `cmddy-update.path`, a root helper that
installs the release CMDdy asks for (it downloads and checks it itself), so CMDdy never needs root or sudo.
Turn it off with `sudo systemctl mask --now cmddy-update.path`.

`cmddy.service` is the same unit for installing by hand (see the comments at its top).

The unit grants `CAP_NET_BIND_SERVICE` (the OpenRC script `capabilities="^cap_net_bind_service"`),
so Caddy can use ports 80/443 without root. If your distribution's own `caddy` service is running,
stop and disable it first (`sudo systemctl disable --now caddy`), because CMDdy runs Caddy itself.

## Docker

```sh
docker compose -f packaging/docker/compose.yaml up -d --build
docker compose -f packaging/docker/compose.yaml logs cmddy    # first admin password
```

See the main README for the environment variables.

## Building CMDdy from source

Needs Go 1.24 or newer and no C compiler:

```sh
./build.sh          # executables plus .deb, .rpm, Arch, Alpine, OPNsense packages, Docker image, Flatpak
# or just this machine:
go build -trimpath -ldflags "-s -w" -o cmddy .
```

## SSH tunnel (no public IP)

Settings → SSH tunnel uses the system's OpenSSH client (`ssh`, package `openssh-client`)
to forward ports from a remote server to Caddy here. The remote server needs
`AllowTcpForwarding yes` and, to accept connections on its public address,
`GatewayPorts clientspecified` in `/etc/ssh/sshd_config`. When the tunnel connects, CMDdy
checks on the server (with `ss`, or `netstat`, `/proc/net/tcp` or `lsof`) that each forwarded port
listens where it should, and shows a warning with fixes if not. Health checks use the server
loopback port 37583 (changeable in the tunnel settings). Under systemd the client is stopped
together with CMDdy.
