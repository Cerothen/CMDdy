package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestWriteSignIn(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("x"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("# my notes\nusername: admin\npassword_hash: \"old\"\nlisten_addr: \":9443\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !Writable(path) || Writable(path+"x") || Writable("") {
		t.Error("Writable")
	}
	if err := WriteSignIn(path, "boss", string(hash)); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	user, got, err := ReadSignIn(data)
	if err != nil || user != "boss" || got != string(hash) {
		t.Fatalf("read back %q %q %v", user, got, err)
	}
	if !strings.Contains(string(data), "# my notes") || !strings.Contains(string(data), ":9443") {
		t.Errorf("other settings lost:\n%s", data)
	}
	if _, _, err := ReadSignIn([]byte("username: admin\npassword_hash: nonsense\n")); err == nil {
		t.Error("accepted a hash that is not bcrypt")
	}
}
