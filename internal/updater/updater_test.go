package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestCompare(t *testing.T) {
	ordered := []string{"dev", "v0.0.0-dev.5", "v0.1.0-alpha", "v0.1.0-beta.2", "v0.1.0-beta.10", "v0.1.0-rc.1", "v0.1.0", "0.1.1", "v0.2.0", "v1.0.0", "v10.0.0", "v2026.11.30.2359", "2026.12.01.0005", "v2026.12.01.0512", "v2026.12.01.1300", "v2027.01.01.0000"}
	for i := range ordered {
		for j := range ordered {
			want := cmpInt(i, j)
			if ordered[i] == "dev" && ordered[j] == "dev" {
				want = 0
			}
			if got := Compare(ordered[i], ordered[j]); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	if Compare("v1.2.3+build.7", "1.2.3") != 0 {
		t.Error("build metadata should be ignored")
	}
	for _, bad := range []string{"dev", "", "1.2", "v1.2.x", "1.2.3-", "2026.12.01.05.12", "2026.12..0512"} {
		if Valid(bad) {
			t.Errorf("Valid(%q) = true", bad)
		}
	}
}

func TestNewestDateVersions(t *testing.T) {
	rels := []Release{
		{Tag: "v0.1.0"}, {Tag: "v0.1.0-beta.5", Prerelease: true},
		{Tag: "v2026.12.01.0512"}, {Tag: "v2026.12.02.0900", Prerelease: true},
	}
	if r := Newest(rels, false); r == nil || r.Tag != "v2026.12.01.0512" {
		t.Errorf("stable newest = %+v, want v2026.12.01.0512", r)
	}
	if r := Newest(rels, true); r == nil || r.Tag != "v2026.12.02.0900" {
		t.Errorf("pre-release newest = %+v, want v2026.12.02.0900", r)
	}
	if Compare("v2026.12.01.0512", "v0.1.0-beta.5") <= 0 {
		t.Error("a date version must be newer than the old beta releases")
	}
	if got := ArchiveName("v2026.12.01.0512", "linux", "amd64"); got != "cmddy-2026.12.01.0512-linux-amd64.tar.gz" {
		t.Errorf("ArchiveName = %s", got)
	}
}

func TestNewest(t *testing.T) {
	rels := []Release{
		{Tag: "v0.1.0"}, {Tag: "v0.2.0-beta.1", Prerelease: true}, {Tag: "nightly"}, {Tag: "v0.1.1"},
	}
	if r := Newest(rels, false); r == nil || r.Tag != "v0.1.1" {
		t.Errorf("stable newest = %+v, want v0.1.1", r)
	}
	if r := Newest(rels, true); r == nil || r.Tag != "v0.2.0-beta.1" {
		t.Errorf("pre-release newest = %+v, want v0.2.0-beta.1", r)
	}
	if r := Newest([]Release{{Tag: "v1.0.0-rc.1"}}, false); r != nil {
		t.Errorf("a suffixed tag must count as a pre-release, got %+v", r)
	}
}

func TestArchiveName(t *testing.T) {
	if got := ArchiveName("v0.1.0-beta.2", "windows", "arm64"); got != "cmddy-0.1.0-beta.2-windows-arm64.zip" {
		t.Error(got)
	}
	if got := ArchiveName("v1.0.0", "linux", "amd64"); got != "cmddy-1.0.0-linux-amd64.tar.gz" {
		t.Error(got)
	}
}

func TestDetect(t *testing.T) {
	none := func(string) string { return "" }
	no := func(string) bool { return false }
	cases := []struct {
		exe, goos, goarch string
		env               func(string) string
		exists            func(string) bool
		kind              string
	}{
		{"/opt/cmddy/cmddy", "linux", "amd64", none, no, KindPortable},
		{`C:\CMDdy\cmddy.exe`, "windows", "amd64", none, no, KindPortable},
		{"/usr/bin/cmddy", "linux", "amd64", none, no, KindPackage},
		{"/bin/cmddy", "linux", "arm64", none, no, KindPackage},
		{"/usr/local/bin/cmddy", "linux", "amd64", none, no, KindPortable},
		{"/usr/local/bin/cmddy", "freebsd", "amd64", none, no, KindPackage},
		{"/app/bin/cmddy", "linux", "amd64", none, no, KindFlatpak},
		{"/x/cmddy", "linux", "amd64", func(k string) string { return map[string]string{"FLATPAK_ID": "io.github.cerothen.CMDdy"}[k] }, no, KindFlatpak},
		{"/usr/bin/cmddy", "linux", "amd64", none, func(p string) bool { return p == "/.dockerenv" }, KindContainer},
		{"/opt/cmddy", "darwin", "amd64", none, no, KindUnsupported},
		{"/opt/cmddy", "linux", "386", none, no, KindUnsupported},
		{"/usr/bin/cmddy", "linux", "mipsle", none, func(p string) bool { return p == "/etc/openwrt_release" }, KindPackage},
	}
	for _, c := range cases {
		in := detect(c.exe, c.goos, c.goarch, c.env, c.exists)
		if c.goarch == "mipsle" && in.Reason != openwrtReason {
			t.Errorf("OpenWrt reason = %q", in.Reason)
		}
		if in.Kind != c.kind || in.SelfUpdate != (c.kind == KindPortable) || (in.Reason == "") != in.SelfUpdate {
			t.Errorf("detect(%s, %s/%s) = %+v, want kind %s", c.exe, c.goos, c.goarch, in, c.kind)
		}
	}
}

func TestParseSums(t *testing.T) {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("B", 64)
	got := ParseSums(strings.NewReader(a + "  cmddy-1.0.0-linux-amd64.tar.gz\n" + b + " *cmddy-1.0.0-windows-amd64.zip\nbogus line\nzz  x\n"))
	if len(got) != 2 || got["cmddy-1.0.0-linux-amd64.tar.gz"] != a || got["cmddy-1.0.0-windows-amd64.zip"] != strings.ToLower(b) {
		t.Errorf("ParseSums = %v", got)
	}
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	_ = zw.Close()
	return buf.Bytes()
}

func TestExtract(t *testing.T) {
	got, err := extract(tarGz(t, map[string]string{"./LICENSE": "l", "./cmddy": "BIN"}), false)
	if err != nil || string(got) != "BIN" {
		t.Errorf("tar: %q %v", got, err)
	}
	got, err = extract(zipOf(t, map[string]string{"LICENSE": "l", "cmddy.exe": "EXE"}), true)
	if err != nil || string(got) != "EXE" {
		t.Errorf("zip: %q %v", got, err)
	}
	if _, err := extract(tarGz(t, map[string]string{"./README.md": "r"}), false); err == nil {
		t.Error("an archive without the executable must fail")
	}
}

// releaseServer serves a release list with one archive and its SHA256SUMS.
func releaseServer(t *testing.T, tag string, archive []byte, sum string, hits *int32) *httptest.Server {
	t.Helper()
	name := ArchiveName(tag, runtime.GOOS, runtime.GOARCH)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			if hits != nil {
				atomic.AddInt32(hits, 1)
			}
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{
				{"tag_name": "v9.9.9", "draft": true},
				{"tag_name": tag, "name": "CMDdy " + tag, "html_url": "https://example.invalid/" + tag, "body": "notes", "prerelease": strings.Contains(tag, "-"),
					"assets": []map[string]interface{}{
						{"name": name, "browser_download_url": srv.URL + "/dl/" + name, "size": len(archive)},
						{"name": "SHA256SUMS", "browser_download_url": srv.URL + "/dl/SHA256SUMS"},
					}},
			})
		case "/dl/" + name:
			_, _ = w.Write(archive)
		case "/dl/SHA256SUMS":
			fmt.Fprintf(w, "%s  %s\n", sum, name)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func archiveFor(t *testing.T, bin string) []byte {
	if runtime.GOOS == "windows" {
		return zipOf(t, map[string]string{"cmddy.exe": bin})
	}
	return tarGz(t, map[string]string{"./cmddy": bin})
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestDownloadVerifiesChecksum(t *testing.T) {
	arc := archiveFor(t, "NEWBIN")
	for _, c := range []struct {
		sum    string
		wantOK bool
	}{{sha(arc), true}, {strings.Repeat("0", 64), false}} {
		srv := releaseServer(t, "v2.0.0", arc, c.sum, nil)
		rels, err := FetchReleases(context.Background(), srv.Client(), srv.URL+"/releases", "test")
		if err != nil || len(rels) != 1 {
			t.Fatalf("FetchReleases = %v, %v (drafts must be skipped)", rels, err)
		}
		bin, err := Download(context.Background(), srv.Client(), &rels[0], runtime.GOOS, runtime.GOARCH, "test")
		if c.wantOK && (err != nil || string(bin) != "NEWBIN") {
			t.Errorf("good checksum: %q, %v", bin, err)
		}
		if !c.wantOK && (err == nil || !strings.Contains(err.Error(), "checksum mismatch")) {
			t.Errorf("bad checksum: want a mismatch error, got %v", err)
		}
	}
}

func TestManagerCheck(t *testing.T) {
	var hits int32
	srv := releaseServer(t, "v1.1.0-beta.1", archiveFor(t, "x"), strings.Repeat("0", 64), &hits)
	set := models.UpdateSettings{Mode: models.UpdateNotify, Channel: models.UpdateStable, IntervalHours: 24}
	var notified []string
	m := &Manager{Version: "1.0.0", Exe: filepath.Join(t.TempDir(), "cmddy"), API: srv.URL + "/releases", Client: srv.Client(),
		Settings: func() models.UpdateSettings { return set }, OnAvailable: func(r Release) { notified = append(notified, r.Tag) }}

	if st := m.Check(context.Background()); st.Available || st.Latest != nil || st.Error != "" {
		t.Errorf("stable channel must ignore the beta: %+v", st)
	}
	set.Channel = models.UpdatePrerelease
	st := m.Check(context.Background())
	if !st.Available || st.Latest == nil || st.Latest.Tag != "v1.1.0-beta.1" || st.CheckedAt == nil || st.NextCheck == nil {
		t.Errorf("pre-release channel: %+v", st)
	}
	m.Check(context.Background())
	if len(notified) != 1 {
		t.Errorf("notified %v, want one notification per release", notified)
	}

	m.Version = "dev"
	if st := m.Check(context.Background()); st.Available {
		t.Error("a dev build must not offer updates")
	}
	m.Version = "1.1.0"
	if st := m.Check(context.Background()); st.Available {
		t.Error("an older release must not be offered")
	}
	if err := m.Install(); err == nil {
		t.Error("Install without a newer release must fail")
	}
}

func TestReplace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the new executable")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "cmddy")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Replace(exe, []byte("#!/bin/sh\necho cmddy 1.0.0\n"), "v2.0.0"); err == nil {
		t.Error("a binary reporting the wrong version must be refused")
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Errorf("refused update changed the executable: %q", b)
	}
	if err := Replace(exe, []byte("#!/bin/sh\necho cmddy 2.0.0\n"), "v2.0.0"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); !strings.Contains(string(b), "2.0.0") {
		t.Errorf("executable not replaced: %q", b)
	}
	for _, left := range []string{exe + ".old", exe + ".new"} {
		if _, err := os.Stat(left); err == nil {
			t.Errorf("%s left behind", left)
		}
	}
}

func TestPackageManagerAndAssets(t *testing.T) {
	no := func(string) bool { return false }
	noGlob := func(string) ([]string, error) { return nil, nil }
	noRead := func(string) ([]byte, error) { return nil, os.ErrNotExist }
	if pm := packageManager("freebsd", no, noGlob, noRead, no); pm != PMPkg {
		t.Errorf("freebsd = %q", pm)
	}
	if pm := packageManager("linux", func(p string) bool { return p == "/var/lib/dpkg/info/cmddy.list" }, noGlob, noRead, no); pm != PMDpkg {
		t.Errorf("dpkg = %q", pm)
	}
	if pm := packageManager("linux", no, func(string) ([]string, error) { return []string{"x"}, nil }, noRead, no); pm != PMPacman {
		t.Errorf("pacman = %q", pm)
	}
	apk := func(string) ([]byte, error) { return []byte("C:x\nP:cmddy\nV:1\n"), nil }
	if pm := packageManager("linux", no, noGlob, apk, no); pm != PMApk {
		t.Errorf("apk = %q", pm)
	}
	if pm := packageManager("linux", no, noGlob, noRead, func(n string) bool { return n == "rpm" }); pm != PMRpm {
		t.Errorf("rpm = %q", pm)
	}
	r := Release{Tag: "v2026.12.01.0512", Assets: []Asset{
		{Name: "cmddy_2026.12.01.0512_amd64.deb"}, {Name: "cmddy-2026.12.01.0512-1.x86_64.rpm"},
		{Name: "cmddy-2026.12.01.0512-1-x86_64.pkg.tar.zst"}, {Name: "cmddy_2026.12.01.0512_openwrt-x86_64.apk"},
		{Name: "cmddy_2026.12.01.0512-r1_x86_64.apk"},
		{Name: "cmddy-2026.12.01.0512-opnsense-amd64.pkg"},
	}}
	for pm, want := range map[string]string{
		PMDpkg: "cmddy_2026.12.01.0512_amd64.deb", PMRpm: "cmddy-2026.12.01.0512-1.x86_64.rpm",
		PMPacman: "cmddy-2026.12.01.0512-1-x86_64.pkg.tar.zst", PMApk: "cmddy_2026.12.01.0512-r1_x86_64.apk",
		PMPkg: "cmddy-2026.12.01.0512-opnsense-amd64.pkg",
	} {
		if a, ok := r.PackageAsset(pm, "amd64"); !ok || a.Name != want {
			t.Errorf("%s asset = %q, want %q", pm, a.Name, want)
		}
		if InstallCommand(pm, "/x") == nil {
			t.Errorf("%s has no install command", pm)
		}
	}
	if _, ok := r.PackageAsset(PMDpkg, "arm64"); ok {
		t.Error("no arm64 .deb in this release")
	}
	// OPNsense on FreeBSD 14 takes the FreeBSD 14 package; newer bases the default one.
	r.Assets = append(r.Assets, Asset{Name: "cmddy-2026.12.01.0512-opnsense-fbsd14-amd64.pkg"})
	old := freebsdMajor
	defer func() { freebsdMajor = old }()
	for major, want := range map[string]string{
		"14": "cmddy-2026.12.01.0512-opnsense-fbsd14-amd64.pkg",
		"15": "cmddy-2026.12.01.0512-opnsense-amd64.pkg",
	} {
		freebsdMajor = func() string { return major }
		if a, ok := r.PackageAsset(PMPkg, "amd64"); !ok || a.Name != want {
			t.Errorf("FreeBSD %s: pkg asset = %q, want %q", major, a.Name, want)
		}
	}
}

func TestPackageInfoPermission(t *testing.T) {
	in := InstallInfo{Kind: KindPackage}
	got := packageInfo(in, PMDpkg, false, false, "cmddy")
	if got.SelfUpdate || !strings.Contains(got.Reason, "update helper") || got.Manager != PMDpkg {
		t.Errorf("no permission: %+v", got)
	}
	if got := packageInfo(in, PMDpkg, true, false, "root"); !got.SelfUpdate || got.Reason != "" || got.Helper {
		t.Errorf("root: %+v", got)
	}
	if got := packageInfo(in, PMDpkg, false, true, "cmddy"); !got.SelfUpdate || got.Reason != "" || !got.Helper {
		t.Errorf("helper: %+v", got)
	}
	if got := packageInfo(in, PMDpkg, true, true, "root"); got.Helper {
		t.Errorf("root updates directly, not through the helper: %+v", got)
	}
	if got := packageInfo(in, "", true, true, "root"); got.SelfUpdate {
		t.Errorf("unknown manager must not self-update: %+v", got)
	}
}

func TestPackageNameCommand(t *testing.T) {
	for _, pm := range []string{PMDpkg, PMRpm, PMPacman, PMPkg} {
		argv := PackageNameCommand(pm, "/x/f")
		if len(argv) == 0 || !strings.Contains(strings.Join(argv, " "), "/x/f") {
			t.Errorf("%s: %v", pm, argv)
		}
	}
	if VerifyPackageName(PMApk, "/x/f") != nil {
		t.Error("apk has no name check and must pass")
	}
}

func TestPackageUpdateCommand(t *testing.T) {
	argv := PackageUpdateCommand("/usr/bin/cmddy", "v2026.12.01.0512", false)
	if argv[0] != "sudo" || argv[len(argv)-1] != "v2026.12.01.0512" || argv[len(argv)-3] != "--update" {
		t.Errorf("argv = %v", argv)
	}
	if argv := PackageUpdateCommand("/usr/bin/cmddy", "v1", true); argv[0] == "sudo" {
		t.Errorf("root must not use sudo: %v", argv)
	}
}
