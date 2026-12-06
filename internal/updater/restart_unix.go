//go:build !windows

package updater

import (
	"os"
	"os/exec"
	"syscall"
)

// Restart replaces this process with the executable at exe, keeping its arguments,
// environment and process id (so service managers see the same process).
func Restart(exe string) error {
	return syscall.Exec(exe, os.Args, os.Environ())
}

// Detach starts argv in its own session, so it keeps running when CMDdy stops.
func Detach(argv []string) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
