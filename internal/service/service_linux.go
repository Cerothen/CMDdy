package service

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

func isWindows() bool { return false }

// RunningAsService reports whether the Windows service manager started the program.
func RunningAsService() bool { return false }

// Run runs fn under the Windows service manager (not used on Linux).
func Run(fn func(stop <-chan struct{})) error { return fmt.Errorf("not a Windows service") }

const unitPath = "/etc/systemd/system/" + Name + ".service"
const openrcPath = "/etc/init.d/" + Name

// OpenRCScript is the init script for OpenRC systems (Alpine, Gentoo) for the given options.
func OpenRCScript(o Options) string {
	u := o.user()
	return `#!/sbin/openrc-run
# OpenRC service for CMDdy, written by "cmddy --install-service".
# Remove it with "cmddy --uninstall-service" (the data directory is kept).
name="CMDdy"
description="` + Description + `"
supervisor=supervise-daemon
command="` + o.Exe + `"
command_args="` + strings.Join(o.args(), " ") + `"
command_user="` + u + `:` + u + `"
directory="` + o.DataDir + `"
# Caddy (a child process) binds the HTTP and HTTPS ports without running as root.
capabilities="^cap_net_bind_service"
respawn_delay=5
respawn_max=0
output_log="/var/log/` + Name + `/` + Name + `.log"
error_log="/var/log/` + Name + `/` + Name + `.log"
export HOME="` + filepath.Join(o.DataDir, "home") + `"
umask 077

depend() {
	need net
	after firewall
}

start_pre() {
	checkpath -d -o ` + u + `:` + u + ` -m 0700 "` + o.DataDir + `" "` + filepath.Join(o.DataDir, "home") + `"
	checkpath -d -o ` + u + `:` + u + ` -m 0750 /var/log/` + Name + `
}
`
}

func haveOpenRC() bool {
	_, err := os.Stat("/sbin/openrc-run")
	return err == nil && have("rc-update")
}

// SystemdUnit is the unit file for the given options.
func SystemdUnit(o Options) string {
	q := func(s string) string { return s } // check() keeps spaces and quotes out
	exec := q(o.Exe)
	for _, a := range o.args() {
		exec += " " + q(a)
	}
	protectHome := "true"
	for _, p := range []string{o.Exe, o.DataDir, o.Config} {
		if p != "" && underHome(p) {
			protectHome = "false"
		}
	}
	u := o.user()
	return `# systemd unit for CMDdy, written by "cmddy --install-service".
# Remove it with "cmddy --uninstall-service" (the data directory is kept).
[Unit]
Description=` + Description + `
Documentation=https://caddyserver.com/docs/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=` + u + `
Group=` + u + `
WorkingDirectory=` + q(o.DataDir) + `
ExecStart=` + exec + `
Restart=on-failure
RestartSec=5
# Caddy (a child process) binds the HTTP and HTTPS ports without running as root.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
Environment=HOME=` + q(filepath.Join(o.DataDir, "home")) + `
LimitNOFILE=1048576
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=full
ProtectHome=` + protectHome + `
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
ReadWritePaths=` + q(o.DataDir) + `

[Install]
WantedBy=multi-user.target
`
}

// Install writes and starts the systemd service, creating its account if needed.
func Install(o Options) error {
	if err := o.check(); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("installing a service needs root: run it again with sudo")
	}
	systemd := have("systemctl") && dirExists("/run/systemd/system")
	if !systemd && !haveOpenRC() {
		return fmt.Errorf("neither systemd nor OpenRC is running on this system; start CMDdy from your init system instead (see README)")
	}
	if err := ensureUser(o.user(), o.DataDir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(o.DataDir, "home"), 0o700); err != nil {
		return err
	}
	if err := chownTree(o.DataDir, o.user()); err != nil {
		return err
	}
	if o.Config != "" && !strings.HasPrefix(o.Config, o.DataDir+string(filepath.Separator)) {
		// The service reads config.yaml but never writes it.
		if err := chgrpReadable(o.Config, o.user()); err != nil {
			return err
		}
	}
	if !systemd {
		if err := writeFile(openrcPath, OpenRCScript(o)); err != nil {
			return err
		}
		if err := os.Chmod(openrcPath, 0o755); err != nil {
			return err
		}
		if err := run("rc-update", "add", Name, "default"); err != nil {
			return err
		}
		if err := run("rc-service", Name, "start"); err != nil {
			return err
		}
		o.printf("Installed and started the %s OpenRC service (%s), running as %s.\n", Name, openrcPath, o.user())
		o.printf("Logs: /var/log/%s/%s.log\n", Name, Name)
		return nil
	}
	if err := writeFile(unitPath, SystemdUnit(o)); err != nil {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", "--now", Name+".service"); err != nil {
		return err
	}
	o.printf("Installed and started the %s systemd service (%s), running as %s.\n", Name, unitPath, o.user())
	o.printf("Logs: journalctl -u %s -f\n", Name)
	if underHome(o.Exe) {
		o.printf("Note: the program is inside a home directory. If the service can't start, copy it to /usr/local/bin and install again from there.\n")
	}
	return nil
}

// Uninstall stops and removes the systemd service. The data and the account are kept.
func Uninstall(o Options) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("removing a service needs root: run it again with sudo")
	}
	if _, err := os.Stat(unitPath); err != nil {
		if _, err := os.Stat(openrcPath); err == nil && haveOpenRC() {
			_ = run("rc-service", Name, "stop")
			_ = run("rc-update", "del", Name, "default")
			if err := os.Remove(openrcPath); err != nil {
				return err
			}
			o.printf("Stopped and removed the %s OpenRC service. The data directory and the %s account were kept.\n", Name, o.user())
			return nil
		}
		return fmt.Errorf("no %s service is installed (%s not found)", Name, unitPath)
	}
	_ = run("systemctl", "disable", "--now", Name+".service")
	if err := os.Remove(unitPath); err != nil {
		return err
	}
	_ = run("systemctl", "daemon-reload")
	o.printf("Stopped and removed the %s service. The data directory and the %s account were kept.\n", Name, o.user())
	return nil
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func ensureUser(name, home string) error {
	if _, err := user.Lookup(name); err == nil {
		return nil
	}
	shell := "/usr/sbin/nologin"
	if _, err := os.Stat(shell); err != nil {
		shell = "/sbin/nologin"
	}
	switch {
	case have("useradd"):
		return run("useradd", "--system", "--user-group", "--home-dir", home, "--no-create-home", "--shell", shell, name)
	case have("adduser"): // BusyBox / Alpine
		_ = run("addgroup", "-S", name)
		return run("adduser", "-S", "-D", "-H", "-h", home, "-s", shell, "-G", name, name)
	}
	return fmt.Errorf("can't create the %s account: neither useradd nor adduser was found", name)
}

func lookupIDs(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	var uid, gid int
	if _, err := fmt.Sscan(u.Uid, &uid); err != nil {
		return 0, 0, err
	}
	if _, err := fmt.Sscan(u.Gid, &gid); err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

// chownTree gives the data directory to the service account (links are not followed).
func chownTree(dir, name string) error {
	uid, gid, err := lookupIDs(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		return os.Lchown(p, uid, gid)
	})
}

// chgrpReadable lets the service's group read a file it does not own (0640).
func chgrpReadable(p, name string) error {
	_, gid, err := lookupIDs(name)
	if err != nil {
		return err
	}
	if err := os.Lchown(p, -1, gid); err != nil {
		return err
	}
	st, err := os.Stat(p)
	if err != nil {
		return err
	}
	return os.Chmod(p, (st.Mode().Perm()&0o700)|0o040)
}

// CanInstall reports why a service can't be installed here (nil when it can).
func CanInstall() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("installing a service needs root: run it again with sudo")
	}
	if !have("systemctl") || !dirExists("/run/systemd/system") {
		return fmt.Errorf("systemd is not running on this system; start CMDdy from your init system instead (see README)")
	}
	return nil
}
