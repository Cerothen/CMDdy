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
	"runtime"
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

// freebsdMajor is the running FreeBSD major version ("15"), or "" on other systems.
var freebsdMajor = func() string {
	if runtime.GOOS != "freebsd" {
		return ""
	}
	out, err := exec.Command("uname", "-r").Output()
	if err != nil {
		return ""
	}
	return strings.SplitN(strings.TrimSpace(string(out)), ".", 2)[0]
}

// PackageAsset returns the release package for package manager pm and goarch.
// OPNsense packages are built for the current FreeBSD base (-opnsense-<arch>.pkg) and
// for FreeBSD 14 (-opnsense-fbsd14-<arch>.pkg): pkg refuses a package for another ABI.
func (r *Release) PackageAsset(pm, goarch string) (Asset, bool) {
	if pm == PMPkg && freebsdMajor() == "14" {
		for _, a := range r.Assets {
			if strings.HasSuffix(a.Name, "-opnsense-fbsd14-"+goarch+".pkg") {
				return a, true
			}
		}
	}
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
			ok = strings.HasSuffix(n, "_"+alt+".apk") // not the OpenWrt _openwrt-<cpu>.apk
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

// packageInfo fills in the package manager and how this process can update with it:
// directly (allowed: root or passwordless sudo) or through the package's root update
// helper (helper).
func packageInfo(in InstallInfo, pm string, allowed, helper bool, who string) InstallInfo {
	in.Manager = pm
	if pm == "" {
		in.Reason = "Installed by the system package manager, which CMDdy could not identify: install the new package from the release."
		return in
	}
	if !allowed && !helper {
		in.Reason = fmt.Sprintf("Installed with %s, but CMDdy runs as %q, which can't install packages, and the package's update helper (%s) is missing. Reinstall the package from the release to add it, or run \"sudo cmddy --update\" on the server.", pm, who, SpoolDir)
		return in
	}
	in.SelfUpdate, in.Reason, in.Helper = true, "", !allowed
	return in
}

// PackageNameCommand is the command that prints the package name inside file (nil = pm
// has none).
func PackageNameCommand(pm, file string) []string {
	switch pm {
	case PMDpkg:
		return []string{"dpkg-deb", "--field", file, "Package"}
	case PMRpm:
		return []string{"rpm", "-qp", "--queryformat", "%{NAME}", file}
	case PMPacman:
		return []string{"pacman", "-Qqp", file}
	case PMPkg:
		return []string{"pkg", "query", "-F", file, "%n"}
	}
	return nil
}

// VerifyPackageName checks that file is the cmddy package before it is installed.
func VerifyPackageName(pm, file string) error {
	argv := PackageNameCommand(pm, file)
	if argv == nil {
		return nil
	}
	out, err := exec.Command(argv[0], argv[1:]...).Output()
	if err != nil {
		return fmt.Errorf("reading the package name of %s: %v", filepath.Base(file), err)
	}
	if n := strings.TrimSpace(string(out)); n != "cmddy" {
		return fmt.Errorf("%s is the package %q, not cmddy: not installed", filepath.Base(file), n)
	}
	return nil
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
