package service

import "os"

// Installed reports whether a CMDdy service (systemd unit or OpenRC script) exists.
func Installed() bool {
	if have("systemctl") && dirExists("/run/systemd/system") {
		return run("systemctl", "cat", Name+".service") == nil
	}
	_, err := os.Stat(openrcPath)
	return err == nil
}

// Stop stops the service.
func Stop() error {
	if have("systemctl") && dirExists("/run/systemd/system") {
		return run("systemctl", "stop", Name+".service")
	}
	return run("rc-service", Name, "stop")
}

// Start starts the service.
func Start() error {
	if have("systemctl") && dirExists("/run/systemd/system") {
		return run("systemctl", "start", Name+".service")
	}
	return run("rc-service", Name, "start")
}
