package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPriorityAndDefaults(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Write <datadir>/config.yaml
	dataCfg := filepath.Join(dataDir, "config.yaml")
	if err := os.WriteFile(dataCfg, []byte("username: datauser\nlisten_addr: \":9001\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Write explicit --config file
	explicitCfg := filepath.Join(tmp, "explicit.yaml")
	if err := os.WriteFile(explicitCfg, []byte("username: explicituser\ncaddy_bin: /custom/caddy\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Explicit --config wins over <datadir>/config.yaml
	cfg, err := Load(explicitCfg, dataDir)
	if err != nil {
		t.Fatalf("Load explicit failed: %v", err)
	}
	if cfg.Username != "explicituser" {
		t.Fatalf("expected explicituser, got %q", cfg.Username)
	}
	if cfg.CaddyBin != "/custom/caddy" {
		t.Fatalf("expected /custom/caddy, got %q", cfg.CaddyBin)
	}
	if cfg.DBPath != filepath.Join(dataDir, "cmddy.db") {
		t.Fatalf("expected default DBPath inside dataDir, got %q", cfg.DBPath)
	}

	// 2. Without --config, <datadir>/config.yaml is picked up
	cfg2, err := Load("", dataDir)
	if err != nil {
		t.Fatalf("Load datadir failed: %v", err)
	}
	if cfg2.Username != "datauser" || cfg2.ListenAddr != ":9001" {
		t.Fatalf("unexpected datadir config: %+v", cfg2)
	}

	// 3. Explicit --config pointing to nonexistent file returns error
	if _, err := Load(filepath.Join(tmp, "missing.yaml"), dataDir); err == nil {
		t.Fatal("expected error for missing explicit config path")
	}
}

// An install from before the rename has its database renamed to cmddy.db once.
func TestLegacyDBName(t *testing.T) {
	dir := t.TempDir()
	if got := dbFile(dir); filepath.Base(got) != "cmddy.db" {
		t.Fatalf("new install: %s", got)
	}
	for _, f := range []string{LegacyDBName, LegacyDBName + "-wal"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := dbFile(dir); filepath.Base(got) != "cmddy.db" {
		t.Fatalf("legacy install: %s", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "cmddy.db-wal")); string(b) != LegacyDBName+"-wal" {
		t.Fatal("WAL not moved with the database")
	}
	if _, err := os.Stat(filepath.Join(dir, LegacyDBName)); err == nil {
		t.Fatal("old file still there")
	}
}
