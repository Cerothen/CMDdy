//go:build linux

package tunnel

import (
	"os/exec"
	"syscall"
)

// hideWindow (Linux): the ssh client is stopped if CMDdy dies, so it never keeps
// the remote ports open after a crash.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}
