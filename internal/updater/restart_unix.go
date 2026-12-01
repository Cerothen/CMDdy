//go:build !windows

package updater

import (
	"os"
	"syscall"
)

// Restart replaces this process with the executable at exe, keeping its arguments,
// environment and process id (so service managers see the same process).
func Restart(exe string) error {
	return syscall.Exec(exe, os.Args, os.Environ())
}
