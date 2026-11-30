//go:build !windows && !linux && !darwin && !freebsd

package service

import (
	"fmt"
	"runtime"
)

func isWindows() bool { return false }

// RunningAsService reports whether the Windows service manager started the program.
func RunningAsService() bool { return false }

// Run runs fn under the Windows service manager (not used here).
func Run(fn func(stop <-chan struct{})) error { return fmt.Errorf("not a Windows service") }

// Install is not available on this system.
func Install(o Options) error {
	return fmt.Errorf("installing a service is not supported on %s", runtime.GOOS)
}

// Uninstall is not available on this system.
func Uninstall(o Options) error {
	return fmt.Errorf("removing a service is not supported on %s", runtime.GOOS)
}

// CanInstall reports why a service can't be installed here (nil when it can).
func CanInstall() error {
	return fmt.Errorf("installing a service is not supported on %s", runtime.GOOS)
}
