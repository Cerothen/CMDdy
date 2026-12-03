package plugins

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func writeZip(t *testing.T, files map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tc.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return p
}

func TestExtractToolchain(t *testing.T) {
	const pfx = "golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/"
	dest := t.TempDir()
	z := writeZip(t, map[string]string{pfx + "bin/go": "go", pfx + "src/a.go": "package a", "no-at-sign": "x"})
	if err := extractToolchain(z, dest); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "bin", "go")); err != nil || string(b) != "go" {
		t.Fatalf("bin/go: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "no-at-sign")); err == nil {
		t.Fatal("entry outside the toolchain folder was extracted")
	}
}

// Security: a zip entry can't write outside the destination (zip slip).
func TestExtractToolchainZipSlip(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "go")
	for _, name := range []string{
		"golang.org/toolchain@v1/../../evil",
		"golang.org/toolchain@v1/bin/../../../evil",
	} {
		z := writeZip(t, map[string]string{name: "pwned"})
		if err := extractToolchain(z, dest); err == nil {
			t.Errorf("%s: extracted without error", name)
		}
		if _, err := os.Stat(filepath.Join(root, "evil")); err == nil {
			t.Fatalf("%s: wrote outside the destination", name)
		}
	}
}
