package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstalledFlag: a new config starts with installed: false; SetInstalled flips it
// in place, keeping comments, and adds the key to configs from before the flag.
func TestInstalledFlag(t *testing.T) {
	dir := t.TempDir()
	path, _, err := CreateFirstRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Installed == nil || cfg.IsInstalled() {
		t.Fatalf("new config: installed = %v, want explicit false", cfg.Installed)
	}
	if err := SetInstalled(path, true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.Count(string(b), "\ninstalled:") != 1 || !strings.Contains(string(b), "# Superuser credentials") {
		t.Fatalf("rewritten file:\n%s", b)
	}
	if cfg, _ = Load(path, dir); !cfg.IsInstalled() || cfg.Username != "admin" {
		t.Fatalf("after SetInstalled: %+v", cfg)
	}
	if fi, _ := os.Stat(path); os.PathSeparator == '/' && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode changed to %v", fi.Mode())
	}

	// A config from before the flag: the key is missing (nil) until it is added.
	old := filepath.Join(dir, "old.yaml")
	if err := os.WriteFile(old, []byte("username: admin\nlisten_addr: \":9000\""), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, _ = Load(old, dir); cfg.Installed != nil {
		t.Fatalf("old config: installed = %v, want nil", *cfg.Installed)
	}
	if err := SetInstalled(old, true); err != nil {
		t.Fatal(err)
	}
	if cfg, _ = Load(old, dir); !cfg.IsInstalled() || cfg.ListenAddr != ":9000" {
		t.Fatalf("old config after SetInstalled: %+v", cfg)
	}
	if err := SetInstalled("", true); err == nil {
		t.Fatal("an empty path must be refused")
	}
}
