package service

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

func isWindows() bool { return false }

// RunningAsService reports whether the Windows service manager started the program.
func RunningAsService() bool { return false }

// Run runs fn under the Windows service manager (not used on FreeBSD).
func Run(fn func(stop <-chan struct{})) error { return fmt.Errorf("not a Windows service") }

const rcPath = "/usr/local/etc/rc.d/" + Name

// RCScript is the rc.d script for the given options. daemon(8) restarts CMDdy if it
// stops and runs it as the service account.
func RCScript(o Options) string {
	cfg := ""
	if o.Config != "" {
		cfg = " --config " + o.Config
	}
	listen := ""
	if o.Listen != "" {
		listen = " --listen " + o.Listen
	}
	return `#!/bin/sh
# rc.d script for CMDdy, written by "cmddy --install-service".
# Remove it with "cmddy --uninstall-service" (the data directory is kept).
#
# PROVIDE: ` + Name + `
# REQUIRE: LOGIN NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="` + Name + `"
rcvar="` + Name + `_enable"
load_rc_config $name

: ${` + Name + `_enable:="NO"}
: ${` + Name + `_user:="` + o.user() + `"}
: ${` + Name + `_datadir:="` + o.DataDir + `"}

pidfile="/var/run/${name}.pid"
logfile="/var/log/${name}/${name}.log"
start_cmd="${name}_start"
stop_cmd="${name}_stop"
status_cmd="${name}_status"

` + Name + `_start()
{
	if pgrep -F ${pidfile} >/dev/null 2>&1; then
		echo "${name} is already running."
		return 0
	fi
	install -d -o ${` + Name + `_user} -m 0700 ${` + Name + `_datadir} ${` + Name + `_datadir}/home
	install -d -o ${` + Name + `_user} -m 0750 /var/log/${name}
	echo "Starting ${name}."
	# daemon(8) runs CMDdy as the service account and restarts it if it stops.
	env HOME=${` + Name + `_datadir}/home /usr/sbin/daemon -r -R 5 -P ${pidfile} -t ${name} -o ${logfile} -H \
		-u ${` + Name + `_user} ` + o.Exe + ` --datadir ${` + Name + `_datadir}` + cfg + listen + `
}

` + Name + `_stop()
{
	if ! pgrep -F ${pidfile} >/dev/null 2>&1; then
		echo "${name} is not running."
		return 0
	fi
	echo "Stopping ${name}."
	# SIGTERM to daemon(8) stops CMDdy, which stops Caddy, and does not restart it.
	pkill -TERM -F ${pidfile}
	i=0
	while pgrep -F ${pidfile} >/dev/null 2>&1 && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done
	rm -f ${pidfile}
}

` + Name + `_status()
{
	if pgrep -F ${pidfile} >/dev/null 2>&1; then
		echo "${name} is running as pid $(cat ${pidfile})."
	else
		echo "${name} is not running."
		return 1
	fi
}

run_rc_command "$1"
`
}

// Install writes, enables and starts the rc.d service.
func Install(o Options) error {
	if err := o.check(); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("installing a service needs root: run it again as root")
	}
	if err := ensureUser(o.user(), o.DataDir); err != nil {
		return err
	}
	if err := chownTree(o.DataDir, o.user()); err != nil {
		return err
	}
	if err := writeFile(rcPath, RCScript(o)); err != nil {
		return err
	}
	if err := os.Chmod(rcPath, 0o755); err != nil {
		return err
	}
	if err := run("sysrc", Name+"_enable=YES"); err != nil {
		return err
	}
	if err := run("service", Name, "start"); err != nil {
		return err
	}
	o.printf("Installed and started the %s rc.d service (%s), running as %s.\n", Name, rcPath, o.user())
	o.printf("Log: /var/log/%s/%s.log\n", Name, Name)
	o.printf("Note: FreeBSD only lets root bind ports below 1024. Set the HTTP and HTTPS ports in Settings > Caddy (for example 10080 and 10443), or allow it with: sysctl net.inet.ip.portrange.reservedhigh=0\n")
	return nil
}

// Uninstall stops and removes the rc.d service. The data and the account are kept.
func Uninstall(o Options) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("removing a service needs root: run it again as root")
	}
	if _, err := os.Stat(rcPath); err != nil {
		return fmt.Errorf("no %s service is installed (%s not found)", Name, rcPath)
	}
	_ = run("service", Name, "stop")
	_ = run("sysrc", "-x", Name+"_enable")
	if err := os.Remove(rcPath); err != nil {
		return err
	}
	o.printf("Stopped and removed the %s service. The data directory and the %s account were kept.\n", Name, o.user())
	return nil
}

func ensureUser(name, home string) error {
	if _, err := user.Lookup(name); err == nil {
		return nil
	}
	return run("pw", "useradd", name, "-d", home, "-s", "/usr/sbin/nologin", "-c", DisplayName+" service", "-w", "no")
}

func chownTree(dir, name string) error {
	u, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := os.MkdirAll(filepath.Join(dir, "home"), 0o700); err != nil {
		return err
	}
	return filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		return os.Lchown(p, uid, gid)
	})
}

// CanInstall reports why a service can't be installed here (nil when it can).
func CanInstall() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("installing a service needs root: run it again as root")
	}
	return nil
}
