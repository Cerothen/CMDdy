package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// installedLine matches a top-level "installed:" key (with any value and comment).
var installedLine = regexp.MustCompile(`(?m)^installed:[^\r\n]*$`)

// SetInstalled writes "installed: <v>" into the config file at path, replacing an
// existing top-level installed key or appending one. Comments and every other line
// are kept as they are. The file is replaced atomically and keeps its permissions.
func SetInstalled(path string, v bool) error {
	if path == "" {
		return fmt.Errorf("no config file to save the installed flag in")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	line := fmt.Sprintf("installed: %t", v)
	if installedLine.Match(data) {
		data = installedLine.ReplaceAll(data, []byte(line))
	} else {
		if len(data) > 0 && data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		data = append(data, []byte("\n# Set to true by CMDdy once the first-run setup wizard is completed.\n"+line+"\n")...)
	}
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
