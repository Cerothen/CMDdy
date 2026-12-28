package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestCreateFirstRun(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	path, pw, err := CreateFirstRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != 20 || strings.ContainsAny(pw, "0O1lI") {
		t.Fatalf("password %q", pw)
	}
	cfg, err := Load(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Username != "admin" || bcrypt.CompareHashAndPassword([]byte(cfg.PasswordHash), []byte(pw)) != nil {
		t.Fatalf("user %q, hash doesn't match", cfg.Username)
	}
	if cfg.CentralLogs {
		t.Fatal("central_logs must be off by default")
	}
	if cfg.CaddyBin != "caddy" || cfg.ListenAddr != ":8443" {
		t.Fatalf("defaults: %+v", cfg)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("mode %v", fi.Mode())
	}
	before, _ := os.ReadFile(path)
	if _, _, err := CreateFirstRun(dir); err == nil {
		t.Fatal("a second call must not overwrite the file")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("file changed")
	}
}

func TestCreateConfigPortsAndListen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if _, err := CreateConfig(path, 10080, 10443, ":10440"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":10440" || cfg.HTTPPort != 10080 || cfg.HTTPSPort != 10443 {
		t.Fatalf("got listen %q, ports %d/%d", cfg.ListenAddr, cfg.HTTPPort, cfg.HTTPSPort)
	}
	if _, err := CreateConfig(filepath.Join(dir, "bad.yaml"), 0, 0, ":1\"\nusername: x"); err == nil {
		t.Fatal("a listen address with a quote or newline must be refused")
	}
}
