//go:build !windows

package health

import "os/exec"

func hideWindow(*exec.Cmd) {}
