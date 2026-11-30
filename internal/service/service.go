// Package service installs and removes CMDdy as a system service on the operating
// system it runs on (Windows service, systemd, launchd or FreeBSD rc.d), and runs it
// under the Windows service manager.
package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Name is the service's name on every system.
const Name = "cmddy"

// DisplayName is the name people see in service lists.
const DisplayName = "CMDdy"

// Description is the service's description.
const Description = "CMDdy: Caddy supervisor and web UI"

// Options describes the service to install.
type Options struct {
	Exe     string // absolute path of this program
	DataDir string // absolute data directory
	Config  string // absolute config.yaml (empty = the program's own search)
	Listen  string // --listen override (empty = config.yaml)
	User    string // Unix account the service runs as (empty = "cmddy")
	Out     func(format string, a ...interface{})
}

func (o *Options) printf(format string, a ...interface{}) {
	if o.Out != nil {
		o.Out(format, a...)
		return
	}
	fmt.Printf(format, a...)
}

func (o *Options) user() string {
	if strings.TrimSpace(o.User) != "" {
		return strings.TrimSpace(o.User)
	}
	return Name
}

// args are the program's arguments under the service.
func (o *Options) args() []string {
	a := []string{"--datadir", o.DataDir}
	if o.Config != "" {
		a = append(a, "--config", o.Config)
	}
	if o.Listen != "" {
		a = append(a, "--listen", o.Listen)
	}
	return a
}

// check refuses paths that can't be written safely into a service definition.
func (o *Options) check() error {
	if !validUser(o.user()) {
		return fmt.Errorf("service user %q is not a valid account name", o.user())
	}
	for _, p := range []string{o.Exe, o.DataDir, o.Config, o.Listen} {
		if strings.ContainsAny(p, " \t\"'`$\\%;\n\r\x00") && !isWindows() {
			return fmt.Errorf("path %q has characters a service definition can't hold; move it to a plain path", p)
		}
		if strings.ContainsAny(p, "\"\n\r\x00") {
			return fmt.Errorf("path %q has characters a service definition can't hold", p)
		}
	}
	if !filepath.IsAbs(o.Exe) || !filepath.IsAbs(o.DataDir) || (o.Config != "" && !filepath.IsAbs(o.Config)) {
		return fmt.Errorf("the program, data directory and config paths must be absolute")
	}
	return nil
}

func validUser(u string) bool {
	if u == "" || len(u) > 32 {
		return false
	}
	for i, r := range u {
		ok := r >= 'a' && r <= 'z' || r == '_' || (i > 0 && (r >= '0' && r <= '9' || r == '-'))
		if !ok {
			return false
		}
	}
	return true
}

// run runs a command and returns its combined output in the error.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// have reports whether a command is on PATH.
func have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// writeFile writes a service definition (0644, it holds no secrets).
func writeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

// underHome reports whether p is inside a home directory (systemd's ProtectHome).
func underHome(p string) bool {
	for _, h := range []string{"/home/", "/root/", "/run/user/"} {
		if strings.HasPrefix(p+"/", h) {
			return true
		}
	}
	return false
}
