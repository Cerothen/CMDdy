package plugins

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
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

func TestOfficialAsset(t *testing.T) {
	for want, sys := range map[string][2]string{
		"caddy_2.10.2_linux_amd64.tar.gz":   {"linux", "amd64"},
		"caddy_2.10.2_freebsd_amd64.tar.gz": {"freebsd", "amd64"},
		"caddy_2.10.2_linux_armv7.tar.gz":   {"linux", "arm"},
		"caddy_2.10.2_mac_arm64.tar.gz":     {"darwin", "arm64"},
		"caddy_2.10.2_windows_amd64.zip":    {"windows", "amd64"},
	} {
		if got := officialAsset("2.10.2", sys[0], sys[1]); got != want {
			t.Errorf("%v: %s, want %s", sys, got, want)
		}
	}
}

// releaseServer serves a Caddy release v2.10.2 with exe in its archive for this system,
// and sum (or the archive's own checksum when empty) in its checksum list.
func releaseServer(t *testing.T, exe []byte, sum string) {
	t.Helper()
	var archive bytes.Buffer
	if runtime.GOOS == "windows" {
		zw := zip.NewWriter(&archive)
		w, err := zw.Create("caddy.exe")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(exe)
		_ = zw.Close()
	} else {
		gz := gzip.NewWriter(&archive)
		tw := tar.NewWriter(gz)
		if err := tw.WriteHeader(&tar.Header{Name: "caddy", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(exe))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(exe)
		_ = tw.Close()
		_ = gz.Close()
	}
	if sum == "" {
		s := sha512.Sum512(archive.Bytes())
		sum = hex.EncodeToString(s[:])
	}
	asset := officialAsset("2.10.2", runtime.GOOS, runtime.GOARCH)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			http.Redirect(w, r, "/tag/v2.10.2", http.StatusFound)
		case "/tag/v2.10.2":
		case "/download/v2.10.2/caddy_2.10.2_checksums.txt":
			_, _ = w.Write([]byte(sum + "  " + asset + "\n"))
		case "/download/v2.10.2/" + asset:
			_, _ = w.Write(archive.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := CaddyReleasesURL
	CaddyReleasesURL = srv.URL
	t.Cleanup(func() { CaddyReleasesURL = old })
}

// The official Caddy comes from a release archive that must match its checksum.
func TestDownloadOfficial(t *testing.T) {
	m := New(nil, "go", "xcaddy", "caddy", t.TempDir())
	releaseServer(t, []byte("not caddy"), strings.Repeat("0", 128))
	if _, _, err := m.DownloadOfficial(context.Background()); err == nil || !strings.Contains(err.Error(), "SHA-512") {
		t.Fatalf("wrong checksum: %v", err)
	}
	releaseServer(t, []byte("not caddy"), "")
	if _, _, err := m.DownloadOfficial(context.Background()); !errors.Is(err, ErrNotCaddy) {
		t.Fatalf("junk in the archive: %v", err)
	}
	if left, _ := os.ReadDir(m.BinDir()); len(left) != 0 {
		t.Fatalf("failed downloads left files: %v", left)
	}
	exe, err := os.ReadFile(testcaddy.Require(t, testcaddy.Stock, "CADDY_STOCK_BIN"))
	if err != nil {
		t.Fatal(err)
	}
	releaseServer(t, exe, "")
	b, _, err := m.DownloadOfficial(context.Background())
	if err != nil || b.Source != SourceOfficial || b.Size != int64(len(exe)) {
		t.Fatalf("download: %+v %v", b, err)
	}
}

// CancelBuild only reports true while a build runs.
func TestCancelBuildIdle(t *testing.T) {
	m := New(nil, "go", "xcaddy", "caddy", t.TempDir())
	if m.CancelBuild() {
		t.Fatal("cancelled a build that isn't running")
	}
}
