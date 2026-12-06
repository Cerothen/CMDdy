package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestHardenPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not used on Windows")
	}
	dir := filepath.Join(t.TempDir(), "data")
	_ = os.MkdirAll(dir, 0o755)
	files := []string{"cmddy.db", "cmddy.db-wal", "config.yaml", "Caddyfile", "team.basicauth"}
	for _, f := range files {
		_ = os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o644)
	}
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	HardenPermissions(dir, filepath.Join(dir, "config.yaml"), filepath.Join(dir, "cmddy.db"))
	for _, f := range files {
		st, _ := os.Stat(filepath.Join(dir, f))
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %o, want 600", f, st.Mode().Perm())
		}
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Errorf("data dir mode %o", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Join(dir, "notes.txt")); st.Mode().Perm() != 0o644 {
		t.Error("unrelated file changed")
	}
}
