//go:build !windows && !linux

package tunnel

import "os/exec"

func hideWindow(cmd *exec.Cmd) {}
