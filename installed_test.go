package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/config"
	"github.com/Cerothen/CMDdy/internal/database"
)

// TestInstalledStateUpgrade: a config from before the installed flag counts as set up
// when the database has users or hosts (and the answer is saved); an explicit flag wins.
func TestInstalledStateUpgrade(t *testing.T) {
	dir := t.TempDir()
	db, err := database.New(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	write := func(name, body string) *config.Config {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(p, dir)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	saved := func(cfg *config.Config) string {
		b, _ := os.ReadFile(cfg.LoadedFrom)
		return string(b)
	}

	// Old config, empty database: not set up, wizard shown, installed: false saved.
	cfg := write("empty.yaml", "username: admin\n")
	if installedState(cfg, db) || !strings.Contains(saved(cfg), "installed: false") {
		t.Fatalf("empty database: %q", saved(cfg))
	}
	// Explicit false is kept even once users exist (a fresh install mid-wizard).
	if _, err := db.CreateUser("val", "x", "viewer"); err != nil {
		t.Fatal(err)
	}
	if installedState(write("fresh.yaml", "installed: false\n"), db) {
		t.Fatal("explicit installed: false must win")
	}
	// Old config with users: upgraded straight to installed: true.
	cfg = write("old.yaml", "username: admin\n")
	if !installedState(cfg, db) || !strings.Contains(saved(cfg), "installed: true") {
		t.Fatalf("existing setup: %q", saved(cfg))
	}
}
