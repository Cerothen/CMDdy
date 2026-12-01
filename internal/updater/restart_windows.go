//go:build windows

package updater

import (
	"os"
	"os/exec"
)

// Restart starts the executable at exe again with the same arguments; the caller then
// exits. (A Windows service is restarted by its recovery actions instead.)
func Restart(exe string) error {
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Start()
}
