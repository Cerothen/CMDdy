package testcaddy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPathPrefersEnvironment(t *testing.T) {
	t.Setenv("CMDDY_TEST_CADDY", "/x/caddy")
	if got := Path(Full, "CMDDY_TEST_UNSET", "CMDDY_TEST_CADDY"); got != "/x/caddy" {
		t.Errorf("got %q", got)
	}
}

func TestPathFindsRepoBinary(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "internal", "pkg")
	_ = os.MkdirAll(sub, 0o755)
	t.Chdir(sub)
	if got := Path(Stock); got != "" {
		t.Errorf("no binary yet, got %q", got)
	}
	name := Stock
	if filepath.Separator == '\\' {
		name += ".exe"
	}
	bin := filepath.Join(root, "test", "caddy", name)
	_ = os.MkdirAll(filepath.Dir(bin), 0o755)
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := Path(Stock); got != bin {
		t.Errorf("got %q, want %q", got, bin)
	}
}
