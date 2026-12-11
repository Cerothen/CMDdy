package caddyfile

import (
	"path/filepath"
	"testing"
)

func TestBasicAuthFilePathStaysInDataDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	g := &Generator{dataDir: dir}
	for _, n := range []string{"", ".", "..", "a..b"} {
		if p := g.BasicAuthFilePath(n); p != "" {
			t.Errorf("BasicAuthFilePath(%q) = %q, want rejected", n, p)
		}
	}
	if got, want := g.BasicAuthFilePath("../../etc/users"), filepath.Join(dir, "users.basicauth"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
