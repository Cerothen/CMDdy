//go:build windows

package health

import (
	"os/exec"
	"syscall"
)

// hideWindow keeps ping from flashing a console window.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
