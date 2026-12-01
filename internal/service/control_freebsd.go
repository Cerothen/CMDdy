package service

import "os"

// Installed reports whether the CMDdy rc.d service exists.
func Installed() bool {
	_, err := os.Stat(rcPath)
	return err == nil
}

// Stop stops the service.
func Stop() error { return run("service", Name, "onestop") }

// Start starts the service.
func Start() error { return run("service", Name, "onestart") }
