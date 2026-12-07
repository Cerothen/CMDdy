package plugins

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// A file that is not an executable, an executable for another OS, and a Go program
// that isn't Caddy (this test binary) are all refused.
func TestValidateRejectsNonCaddy(t *testing.T) {
	dir := t.TempDir()
	txt := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(txt, []byte("#!/bin/sh\necho v2.9.0\n"), 0o755)
	if _, err := ValidateCaddyBinary(txt); !errors.Is(err, ErrNotCaddy) {
		t.Errorf("script accepted: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateCaddyBinary(self); !errors.Is(err, ErrNotCaddy) || !strings.Contains(err.Error(), "not built from") {
		t.Errorf("non-Caddy Go program accepted: %v", err)
	}
	other := map[string]string{"windows": "linux", "linux": "windows", "darwin": "windows"}[runtime.GOOS]
	if other != "" {
		if err := checkFormat(self, other, runtime.GOARCH); !errors.Is(err, ErrNotCaddy) {
			t.Errorf("executable for %s accepted as %s: %v", runtime.GOOS, other, err)
		}
	}
	if err := checkFormat(self, runtime.GOOS, runtime.GOARCH); err != nil {
		t.Errorf("own executable refused: %v", err)
	}
	if runtime.GOARCH == "amd64" {
		if err := checkFormat(self, runtime.GOOS, "arm64"); !errors.Is(err, ErrNotCaddy) {
			t.Errorf("amd64 executable accepted as arm64: %v", err)
		}
	}
}

// A real Caddy is accepted, installed as caddy_upload_<time> and listed as an upload;
// a rejected file leaves nothing behind.
func TestInstallBinary(t *testing.T) {
	m := New(nil, "go", "xcaddy", "caddy", t.TempDir())
	if _, _, err := m.InstallBinary(bytes.NewReader([]byte("not caddy")), SourceUpload); !errors.Is(err, ErrNotCaddy) {
		t.Fatalf("junk accepted: %v", err)
	}
	if _, _, err := m.InstallBinary(bytes.NewReader(nil), "bogus"); err == nil {
		t.Fatal("unknown source accepted")
	}
	if left, _ := os.ReadDir(m.BinDir()); len(left) != 0 {
		t.Fatalf("rejected upload left files: %v", left)
	}
	bin := testcaddy.Require(t, testcaddy.Stock, "CADDY_STOCK_BIN")
	f, err := os.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, ver, err := m.InstallBinary(f, SourceUpload)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	raw, _ := os.ReadFile(bin)
	if want := sha256.Sum256(raw); b.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("sha256 %q, want %x", b.SHA256, want)
	}
	if !strings.HasPrefix(b.Name, "caddy_upload_") || !strings.HasPrefix(ver, "v2.") {
		t.Fatalf("installed %+v %q", b, ver)
	}
	list := m.ListBuiltBinaries()
	if len(list) != 1 || list[0].Source != SourceUpload || len(list[0].Plugins) != 0 {
		t.Fatalf("listed %+v", list)
	}
	mods, err := ModulesOf(b.Path)
	if err != nil || len(mods) < 10 {
		t.Fatalf("modules: %d %v", len(mods), err)
	}
}

// CancelBuild only reports true while a build runs.
func TestCancelBuildIdle(t *testing.T) {
	m := New(nil, "go", "xcaddy", "caddy", t.TempDir())
	if m.CancelBuild() {
		t.Fatal("cancelled a build that isn't running")
	}
}
