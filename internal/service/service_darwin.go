package service

import (
	"fmt"
	"html"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

func isWindows() bool { return false }

// RunningAsService reports whether the Windows service manager started the program.
func RunningAsService() bool { return false }

// Run runs fn under the Windows service manager (not used on macOS).
func Run(fn func(stop <-chan struct{})) error { return fmt.Errorf("not a Windows service") }

// plistPath is a LaunchDaemon when run as root (starts at boot), else a LaunchAgent.
func plistPath() string {
	if os.Geteuid() == 0 {
		return "/Library/LaunchDaemons/" + Name + ".plist"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", Name+".plist")
}

// LaunchdPlist is the launchd job for the given options.
func LaunchdPlist(o Options, userName string) string {
	x := html.EscapeString
	args := "    <string>" + x(o.Exe) + "</string>\n"
	for _, a := range o.args() {
		args += "    <string>" + x(a) + "</string>\n"
	}
	userKey := ""
	if userName != "" {
		userKey = "  <key>UserName</key><string>" + x(userName) + "</string>\n"
	}
	log := filepath.Join(o.DataDir, Name+".log")
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Written by "cmddy --install-service"; remove with "cmddy --uninstall-service". -->
<plist version="1.0">
<dict>
  <key>Label</key><string>` + Name + `</string>
  <key>ProgramArguments</key>
  <array>
` + args + `  </array>
` + userKey + `  <key>WorkingDirectory</key><string>` + x(o.DataDir) + `</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>` + x(log) + `</string>
  <key>StandardErrorPath</key><string>` + x(log) + `</string>
</dict>
</plist>
`
}

// Install writes and loads the launchd job.
func Install(o Options) error {
	if err := o.check(); err != nil {
		return err
	}
	// As root the job runs as the data directory's owner, so CMDdy and Caddy don't run
	// as root (macOS lets any user bind ports below 1024).
	runAs := ""
	if os.Geteuid() == 0 {
		if st, err := os.Stat(o.DataDir); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 {
				if u, err := user.LookupId(strconv.Itoa(int(sys.Uid))); err == nil {
					runAs = u.Username
				}
			}
		}
	}
	p := plistPath()
	_ = run("launchctl", "unload", p)
	if err := writeFile(p, LaunchdPlist(o, runAs)); err != nil {
		return err
	}
	if err := run("launchctl", "load", "-w", p); err != nil {
		return err
	}
	who := runAs
	if who == "" {
		who = "you"
		if os.Geteuid() == 0 {
			who = "root"
		}
	}
	o.printf("Installed and started the %s launchd job (%s), running as %s.\n", Name, p, who)
	o.printf("Log: %s\n", filepath.Join(o.DataDir, Name+".log"))
	if os.Geteuid() != 0 {
		o.printf("Note: as a LaunchAgent it runs while you are signed in. Install with sudo to start it at boot.\n")
	}
	return nil
}

// Uninstall unloads and removes the launchd job. The data directory is kept.
func Uninstall(o Options) error {
	p := plistPath()
	if _, err := os.Stat(p); err != nil {
		return fmt.Errorf("no %s launchd job is installed (%s not found)", Name, p)
	}
	_ = run("launchctl", "unload", "-w", p)
	if err := os.Remove(p); err != nil {
		return err
	}
	o.printf("Stopped and removed the %s launchd job. The data directory was kept.\n", Name)
	return nil
}

// CanInstall reports why a service can't be installed here (nil when it can).
func CanInstall() error { return nil }
