package plugins

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateModule(t *testing.T) {
	good := [][2]string{{"github.com/mholt/caddy-l4", ""}, {"github.com/caddy-dns/cloudflare", "v0.2.1"}, {"github.com/greenpau/caddy-security", "main"}, {"go.example.org/x/y_z", "v1.0.0-20240101-abcdef"}}
	for _, g := range good {
		if err := ValidateModule(g[0], g[1]); err != nil {
			t.Errorf("%v refused: %v", g, err)
		}
	}
	bad := [][2]string{{"-toolexec=evil", ""}, {"github.com/a/b=../local", ""}, {"github.com/a/b c", ""}, {"localpkg", ""}, {"github.com/../etc", ""}, {"github.com/a/b", "-x"}, {"github.com/a/b", "v1 --with x"}, {"", ""}}
	for _, b := range bad {
		if err := ValidateModule(b[0], b[1]); err == nil {
			t.Errorf("%v accepted", b)
		}
	}
}

func TestVerifyModuleZipMismatch(t *testing.T) {
	if os.Getenv("CC_NET_TESTS") == "" {
		t.Skip("set CC_NET_TESTS=1 to reach sum.golang.org")
	}
	p := filepath.Join(t.TempDir(), "x.zip")
	f, _ := os.Create(p)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go")
	_, _ = w.Write([]byte("not go"))
	_ = zw.Close()
	_ = f.Close()
	err := verifyModuleZip(io.Discard, p, "golang.org/toolchain", "v0.0.1-go1.27.4.linux-amd64")
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("want mismatch, got %v", err)
	}
	h, err := sumdbHash("golang.org/toolchain", "v0.0.1-go1.27.4.linux-amd64")
	if err != nil || !strings.HasPrefix(h, "h1:") {
		t.Fatalf("lookup: %q %v", h, err)
	}
}
