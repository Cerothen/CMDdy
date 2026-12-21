//go:build linux || freebsd || darwin

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const agentUser = "cmddyagent"

var rePortArg = regexp.MustCompile(`--port(?:[ =]|</string><string>)(\d+)`)

// existingPort reads "--port N" from an installed service file (0 = none).
func existingPort(file string) int {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	if m := rePortArg.FindSubmatch(b); m != nil {
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	return 0
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func run(name string, args ...string) error {
	c := exec.Command(name, args...)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// copySelf installs this program at dst: the agent's keys are compiled in, so only root
// and the agent's group may read it.
func copySelf(dst, group string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err == nil {
		if d, e := filepath.EvalSymlinks(dst); e == nil && d == self {
			return nil // already running the installed copy
		}
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o750)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if group != "" {
		_ = run("chown", "root:"+group, tmp)
	}
	_ = os.Chmod(tmp, 0o750)
	// Renaming over the running file is safe on Unix: the old process keeps its copy.
	return os.Rename(tmp, dst)
}

func needRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("run this as root (for example with sudo)")
	}
	return nil
}

func portArgs(port, keep int) string {
	if port == 0 {
		port = keep
	}
	if port == 0 {
		return ""
	}
	return " --port " + strconv.Itoa(port)
}
