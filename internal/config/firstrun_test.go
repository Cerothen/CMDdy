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
