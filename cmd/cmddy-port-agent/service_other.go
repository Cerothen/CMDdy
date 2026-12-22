//go:build !linux && !freebsd && !darwin && !windows

package main

import "errors"

func systemConfig() string { return "/etc/cmddy-port-agent/config.json" }

func installService(int, string, bool) error {
	return errors.New("--install is not supported on this system; start the agent with your init system instead")
}

func uninstallService() error {
	return errors.New("--uninstall is not supported on this system")
}
