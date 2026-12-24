package caddy

import (
	"os"
	"strings"
	"testing"
)

// A file where Caddy's folder belongs is named as the problem.
func TestFileInPlaceOfHome(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(HomeDir(dir), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewSupervisor("caddy", "localhost:2019", dir, nil)
	if _, err := s.Validate(""); err == nil || !strings.Contains(err.Error(), HomeDir(dir)+" is a file") {
		t.Errorf("validate: %v", err)
	}
	if err := os.Remove(HomeDir(dir)); err != nil {
		t.Fatal(err)
	}
	if err := EnsureHome(dir); err != nil {
		t.Errorf("without the file: %v", err)
	}
}
