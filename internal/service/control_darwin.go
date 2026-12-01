package service

import "os"

// Installed reports whether the CMDdy launchd job exists.
func Installed() bool {
	_, err := os.Stat(plistPath())
	return err == nil
}

// Stop stops the service.
func Stop() error { return run("launchctl", "unload", plistPath()) }

// Start starts the service.
func Start() error { return run("launchctl", "load", "-w", plistPath()) }
