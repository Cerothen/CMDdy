package updater

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// Package managers CMDdy's packages are installed with.
const (
	PMDpkg   = "dpkg"   // .deb
	PMRpm    = "rpm"    // .rpm
	PMPacman = "pacman" // Arch .pkg.tar.zst
	PMApk    = "apk"    // Alpine .apk
	PMPkg    = "pkg"    // FreeBSD / OPNsense .pkg
)

// packageManager works out which package manager installed CMDdy ("" = unknown).
func packageManager(goos string, exists func(string) bool, glob func(string) ([]string, error), read func(string) ([]byte, error), have func(string) bool) string {
	if goos == "freebsd" {
		return PMPkg
	}
	if exists("/var/lib/dpkg/info/cmddy.list") {
		return PMDpkg
	}
	if m, _ := glob("/var/lib/pacman/local/cmddy-*"); len(m) > 0 {
		return PMPacman
	}
	if b, err := read("/lib/apk/db/installed"); err == nil && bytes.Contains(b, []byte("\nP:cmddy\n")) {
		return PMApk
	}
	if have("rpm") {
		return PMRpm
	}
	return ""
}

// InstallCommand is the command that installs the package file with pm.
func InstallCommand(pm, file string) []string {
	switch pm {
	case PMDpkg:
		return []string{"dpkg", "-i", file}
	case PMRpm:
		return []string{"rpm", "-U", "--replacepkgs", file}
	case PMPacman:
		return []string{"pacman", "-U", "--noconfirm", file}
	case PMApk:
		return []string{"apk", "add", "--allow-untrusted", file}
	case PMPkg:
		return []string{"pkg", "add", "-f", file}
	}
	return nil
}

// PackageAsset returns the release package for package manager pm and goarch.
func (r *Release) PackageAsset(pm, goarch string) (Asset, bool) {
	alt := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[goarch]
	for _, a := range r.Assets {
		n := a.Name
		var ok bool
		switch pm {
		case PMDpkg:
			ok = strings.HasSuffix(n, "_"+goarch+".deb")
		case PMRpm:
			ok = strings.HasSuffix(n, "."+alt+".rpm")
		case PMPacman:
			ok = strings.HasSuffix(n, ".pkg.tar.zst") && strings.Contains(n, alt)
		case PMApk:
			ok = strings.HasSuffix(n, ".apk") && strings.Contains(n, alt)
		case PMPkg:
			ok = strings.HasSuffix(n, "-opnsense-"+goarch+".pkg")
		}
		if ok {
			return a, true
		}
	}
	return Asset{}, false
}

// CanAdminister reports whether this process can run the package manager and
// service commands: as root, or through sudo without a password.
func CanAdminister() bool {
	if os.Geteuid() == 0 {
		return true
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		return false
	}
	return exec.Command("sudo", "-n", "true").Run() == nil
}

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "this account"
}

// packageInfo fills in the package manager and whether this process may use it.
func packageInfo(in InstallInfo, pm string, allowed bool, who string) InstallInfo {
	in.Manager = pm
	if pm == "" {
		in.Reason = "Installed by the system package manager, which CMDdy could not identify: install the new package from the release."
		return in
	}
	if !allowed {
		in.Reason = fmt.Sprintf("Installed with %s, but CMDdy runs as %q, which lacks the permission to install packages (it needs root or passwordless sudo). Run \"sudo cmddy --update\" on the server, or install the new package from the release.", pm, who)
		return in
	}
	in.SelfUpdate, in.Reason = true, ""
	return in
}

// DownloadPackage fetches the release package for pm/goarch into dir, checks it against
// the release's SHA256SUMS and returns its path.
func DownloadPackage(ctx context.Context, c *http.Client, r *Release, pm, goarch, dir, userAgent string) (string, error) {
	a, ok := r.PackageAsset(pm, goarch)
	if !ok {
		return "", fmt.Errorf("release %s has no %s package for %s", r.Tag, pm, goarch)
	}
	b, err := downloadVerified(ctx, c, r, a, maxArchive, userAgent)
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, filepath.Base(a.Name))
	if err := os.WriteFile(p, b, 0o644); err != nil {
		return "", err
	}
	return p, nil
}
