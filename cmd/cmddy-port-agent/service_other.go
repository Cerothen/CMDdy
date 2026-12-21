//go:build !linux && !freebsd && !darwin && !windows

package main

import "errors"

func installService(int, bool) error {
	return errors.New("--install is not supported on this system; start the agent with your init system instead")
}

func uninstallService() error {
	return errors.New("--uninstall is not supported on this system")
}
