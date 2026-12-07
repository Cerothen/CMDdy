package caddy

import (
	"os"
	"strings"
	"testing"
)

// Caddy's log goes to logs/caddy.log only while the setting is on.
func TestCaddyLogFileToggle(t *testing.T) {
	s := NewSupervisor("caddy", "localhost:2019", t.TempDir(), nil)
	s.logBuffer.Add("stdout", "before")
	if _, err := os.Stat(s.LogPath()); !os.IsNotExist(err) {
		t.Fatalf("log file written while off: %v", err)
	}
	s.SetFileLog(true)
	s.logBuffer.Add("stderr", "hello")
	s.SetFileLog(false)
	s.logBuffer.Add("stdout", "after")
	b, err := os.ReadFile(s.LogPath())
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b); !strings.HasSuffix(got, " stderr hello\n") || strings.Contains(got, "before") || strings.Contains(got, "after") {
		t.Fatalf("log file = %q", got)
	}
}
