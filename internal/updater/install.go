package updater

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Install kinds.
const (
	KindPortable    = "portable"    // an extracted release archive: CMDdy replaces itself
	KindPackage     = "package"     // installed by a package manager
	KindContainer   = "container"   // Docker or Podman image
	KindFlatpak     = "flatpak"     // Flatpak bundle
	KindUnsupported = "unsupported" // no release archive for this OS / architecture
)

const (
	maxArchive = 300 << 20 // largest release archive accepted
	maxBinary  = 300 << 20 // largest executable accepted
	sumsName   = "SHA256SUMS"
)

// InstallInfo says how CMDdy was installed and whether it can replace itself.
type InstallInfo struct {
	Kind       string `json:"kind"`
	SelfUpdate bool   `json:"self_update"`
	Reason     string `json:"reason,omitempty"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Exe        string `json:"exe"`
	Manager    string `json:"manager,omitempty"` // package manager of a KindPackage install
	Helper     bool   `json:"helper,omitempty"`  // a KindPackage install updates through the root update helper
}

// built lists the OS / architecture pairs the release workflow builds archives for.
var built = map[string]bool{
	"linux/amd64": true, "linux/arm64": true, "windows/amd64": true, "windows/arm64": true,
	"darwin/arm64": true, "freebsd/amd64": true,
}

// Detect works out how the executable at exe was installed.
func Detect(exe string) InstallInfo {
	in := detect(exe, runtime.GOOS, runtime.GOARCH, os.Getenv, fileExists)
	if in.Kind == KindPackage && in.Reason != openwrtReason {
		pm := packageManager(runtime.GOOS, fileExists, filepath.Glob, os.ReadFile, func(n string) bool { _, err := exec.LookPath(n); return err == nil })
		return packageInfo(in, pm, pm != "" && CanAdminister(), HelperReady(SpoolDir), currentUser())
	}
	if in.SelfUpdate {
		if err := writable(filepath.Dir(exe)); err != nil {
			in.SelfUpdate = false
			in.Reason = "CMDdy can't write to " + filepath.Dir(exe) + " (" + err.Error() + "). Replace the executable by hand, or give CMDdy's account write access to that folder."
		}
	}
	return in
}

// openwrtReason explains updates of the OpenWrt / GL.iNet package, which CMDdy leaves to
// opkg or apk: the router picks the package for its CPU.
const openwrtReason = "Installed as an OpenWrt package: install the new .ipk (opkg) or .apk (apk) for this router's CPU from the release."

func detect(exe, goos, goarch string, getenv func(string) string, exists func(string) bool) InstallInfo {
	in := InstallInfo{Kind: KindPortable, SelfUpdate: true, OS: goos, Arch: goarch, Exe: exe}
	slash := filepath.ToSlash(exe)
	switch {
	case getenv("FLATPAK_ID") != "" || strings.HasPrefix(slash, "/app/"):
		in.Kind, in.Reason = KindFlatpak, "Installed as a Flatpak: install the new .flatpak bundle from the release (or run flatpak update)."
	case goos == "linux" && (exists("/.dockerenv") || exists("/run/.containerenv")):
		in.Kind, in.Reason = KindContainer, "Running in a container: pull the new image (ghcr.io/cerothen/cmddy) and recreate the container."
	case goos == "linux" && slash == "/usr/bin/cmddy" && exists("/etc/openwrt_release"):
		in.Kind, in.Reason = KindPackage, openwrtReason
	case goos == "linux" && (slash == "/bin/cmddy" || slash == "/usr/bin/cmddy" || slash == "/usr/sbin/cmddy" || slash == "/sbin/cmddy"):
		in.Kind, in.Reason = KindPackage, "Installed by the system package manager: install the new .deb, .rpm, Arch or Alpine package from the release."
	case goos == "freebsd" && slash == "/usr/local/bin/cmddy":
		in.Kind, in.Reason = KindPackage, "Installed as a FreeBSD / OPNsense package: install the new package from the release."
	case !built[goos+"/"+goarch]:
		in.Kind, in.Reason = KindUnsupported, "Releases include no archive for "+goos+"/"+goarch+"."
	}
	if in.Kind != KindPortable {
		in.SelfUpdate = false
	}
	return in
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// writable checks that a file can be created (and renamed) in dir.
func writable(dir string) error {
	f, err := os.CreateTemp(dir, ".cmddy-update-*")
	if err != nil {
		if u := errors.Unwrap(err); u != nil {
			return u
		}
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

// ParseSums reads a sha256sum listing ("<hex>  <name>" per line).
func ParseSums(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 || len(f[0]) != 64 {
			continue
		}
		if _, err := hex.DecodeString(f[0]); err != nil {
			continue
		}
		out[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
	}
	return out
}

// fetch downloads url into w (at most max bytes) and returns the SHA-256 of the data.
func fetch(ctx context.Context, c *http.Client, url, userAgent string, max int64, w io.Writer) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: %s", path.Base(url), resp.Status)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, max+1))
	if err != nil {
		return "", err
	}
	if n > max {
		return "", fmt.Errorf("download %s: larger than %d MB", path.Base(url), max>>20)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// extract returns the executable (cmddy or cmddy.exe) from a release archive.
func extract(archive []byte, windows bool) ([]byte, error) {
	want := "cmddy"
	if windows {
		want = "cmddy.exe"
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, fmt.Errorf("reading the zip: %v", err)
		}
		for _, f := range zr.File {
			if path.Base(f.Name) != want || f.FileInfo().IsDir() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return readMax(rc, maxBinary)
		}
		return nil, fmt.Errorf("the archive holds no %s", want)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("reading the archive: %v", err)
	}
	tr := tar.NewReader(gz)
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("the archive holds no %s", want)
		}
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %v", err)
		}
		if hd.Typeflag == tar.TypeReg && path.Base(hd.Name) == want {
			return readMax(tr, maxBinary)
		}
	}
}

func readMax(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("the executable is larger than %d MB", max>>20)
	}
	return b, nil
}

// downloadVerified fetches asset a of release r and checks it against the release's SHA256SUMS.
func downloadVerified(ctx context.Context, c *http.Client, r *Release, a Asset, max int64, userAgent string) ([]byte, error) {
	sa, ok := r.Asset(sumsName)
	if !ok {
		return nil, fmt.Errorf("release %s has no %s to check the download against", r.Tag, sumsName)
	}
	var sums bytes.Buffer
	if _, err := fetch(ctx, c, sa.URL, userAgent, 1<<20, &sums); err != nil {
		return nil, err
	}
	want := ParseSums(&sums)[a.Name]
	if want == "" {
		return nil, fmt.Errorf("%s lists no checksum for %s", sumsName, a.Name)
	}
	var buf bytes.Buffer
	got, err := fetch(ctx, c, a.URL, userAgent, max, &buf)
	if err != nil {
		return nil, err
	}
	if got != want {
		return nil, fmt.Errorf("checksum mismatch for %s (got %s, want %s): not installed", a.Name, got, want)
	}
	return buf.Bytes(), nil
}

// Download fetches the release archive for goos/goarch, checks it against the
// release's SHA256SUMS and returns the executable inside it.
func Download(ctx context.Context, c *http.Client, r *Release, goos, goarch, userAgent string) ([]byte, error) {
	name := ArchiveName(r.Tag, goos, goarch)
	arch, ok := r.Asset(name)
	if !ok {
		return nil, fmt.Errorf("release %s has no %s", r.Tag, name)
	}
	b, err := downloadVerified(ctx, c, r, arch, maxArchive, userAgent)
	if err != nil {
		return nil, err
	}
	return extract(b, goos == "windows")
}

// Replace puts bin in place of the executable at exe. The previous executable is kept
// as exe.old until the next start (Windows can't delete a running program).
func Replace(exe string, bin []byte, wantVersion string) error {
	mode := os.FileMode(0o755)
	if st, err := os.Stat(exe); err == nil {
		mode = st.Mode().Perm() | 0o100
	}
	next := exe + ".new"
	_ = os.Remove(next)
	if err := os.WriteFile(next, bin, mode); err != nil {
		return err
	}
	if err := checkRuns(next, wantVersion); err != nil {
		_ = os.Remove(next)
		return err
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		_ = os.Remove(next)
		return fmt.Errorf("moving the current executable aside: %v", err)
	}
	if err := os.Rename(next, exe); err != nil {
		_ = os.Rename(old, exe)
		_ = os.Remove(next)
		return fmt.Errorf("putting the new executable in place: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Remove(old)
	}
	return nil
}

// checkRuns starts the new executable with --version and checks that it reports
// wantVersion (empty = any), so a build that can't run here is never put in place.
func checkRuns(bin, wantVersion string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--version").Output()
	if err != nil {
		return fmt.Errorf("the new executable doesn't run here: %v", err)
	}
	if wantVersion != "" && !strings.Contains(string(out), strings.TrimPrefix(wantVersion, "v")) {
		return fmt.Errorf("the new executable reports %q, expected %s", strings.TrimSpace(string(out)), wantVersion)
	}
	return nil
}

// Cleanup removes what an earlier update left next to exe.
func Cleanup(exe string) {
	_ = os.Remove(exe + ".old")
	_ = os.Remove(exe + ".new")
}
