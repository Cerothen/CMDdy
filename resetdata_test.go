package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWipeDataDir: everything in the data directory goes except config.yaml (also when
// it sits in a sub-folder); databases outside it are removed with their -wal files.
func TestWipeDataDir(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	write := func(p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(data, "config.yaml")
	nestedCfg := filepath.Join(data, "etc", "keep.yaml")
	outsideDB := filepath.Join(root, "other", "cmddy.db")
	for _, p := range []string{cfg, nestedCfg, filepath.Join(data, "cmddy.db"), filepath.Join(data, "secret.key"),
		filepath.Join(data, "history", "20260101-000000", "Caddyfile"), filepath.Join(data, "etc", "drop.txt"),
		outsideDB, outsideDB + "-wal", filepath.Join(root, "unrelated.txt")} {
		write(p)
	}
	if err := wipeDataDir(data, []string{cfg, nestedCfg}, []string{outsideDB}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{cfg, nestedCfg, filepath.Join(root, "unrelated.txt")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s should be kept: %v", p, err)
		}
	}
	for _, p := range []string{filepath.Join(data, "cmddy.db"), filepath.Join(data, "secret.key"), filepath.Join(data, "history"),
		filepath.Join(data, "etc", "drop.txt"), outsideDB, outsideDB + "-wal"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should be deleted", p)
		}
	}
	if err := wipeDataDir(filepath.Join(root, "missing"), nil, nil); err != nil {
		t.Fatalf("a missing data directory is not an error: %v", err)
	}
}
