// Command linuxpkg builds the RPM, Arch Linux and Alpine packages of CMDdy with nfpm,
// from packaging/linux/nfpm.yaml, and with -openwrt the OpenWrt / GL.iNet .ipk and .apk
// from packaging/openwrt/nfpm.yaml. It is its own Go module so the packaging libraries
// stay out of CMDdy's dependencies. build.sh runs it from the source folder:
//
//	go run -C packaging/linuxpkg . -root ../.. -bin dist/cmddy-linux-amd64 -arch amd64 \
//	    -version 2026.11.30 -packager rpm -out dist/
//	go run -C packaging/linuxpkg . -root ../.. -bin dist/cmddy-linux-mipsle -openwrt mipsel \
//	    -version 2026.11.30 -packager ipk -out dist/
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/goreleaser/nfpm/v2"
	_ "github.com/goreleaser/nfpm/v2/apk"
	_ "github.com/goreleaser/nfpm/v2/arch"
	_ "github.com/goreleaser/nfpm/v2/ipk"
	_ "github.com/goreleaser/nfpm/v2/rpm"
)

func main() {
	root := flag.String("root", ".", "CMDdy source folder")
	bin := flag.String("bin", "", "linux executable, relative to -root")
	arch := flag.String("arch", "amd64", "amd64 or arm64")
	version := flag.String("version", "", "package version")
	packager := flag.String("packager", "rpm", "rpm, archlinux or apk; ipk or apk with -openwrt")
	openwrt := flag.String("openwrt", "", "build the OpenWrt package for this CPU family: "+strings.Join(openwrtNames(), ", "))
	out := flag.String("out", "dist", "output folder, relative to -root")
	flag.Parse()
	if err := run(*root, *bin, *arch, *version, *packager, *openwrt, *out); err != nil {
		fmt.Fprintln(os.Stderr, "linuxpkg:", err)
		os.Exit(1)
	}
}

// openwrtCPUs maps the CPU families of the OpenWrt packages to the DISTRIB_ARCH patterns
// (/etc/openwrt_release) their preinst script accepts. ARMv7 needs a VFP unit (GOARM=7);
// MIPS executables use software floating point (GOMIPS=softfloat).
var openwrtCPUs = map[string]string{
	"aarch64": "aarch64_*",
	"armv7":   "arm_cortex-a*",
	"mips":    "mips_*",
	"mipsel":  "mipsel_*",
	"x86_64":  "x86_64",
}

func openwrtNames() []string {
	n := make([]string, 0, len(openwrtCPUs))
	for k := range openwrtCPUs {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

func run(root, bin, arch, version, packager, openwrt, out string) error {
	if bin == "" || version == "" {
		return fmt.Errorf("-bin and -version are required")
	}
	config := "packaging/linux/nfpm.yaml"
	if openwrt != "" {
		if _, ok := openwrtCPUs[openwrt]; !ok {
			return fmt.Errorf("-openwrt %q: use one of %s", openwrt, strings.Join(openwrtNames(), ", "))
		}
		if packager != "ipk" && packager != "apk" {
			return fmt.Errorf("-openwrt builds ipk or apk packages, not %q", packager)
		}
		// One package per CPU family, installable on every OpenWrt variant of it: preinst
		// checks the router's CPU instead of the package manager's architecture list.
		config, arch = "packaging/openwrt/nfpm.yaml", "all"
	}
	if err := os.Chdir(root); err != nil {
		return err
	}
	os.Setenv("CMDDY_BIN", bin)
	os.Setenv("CMDDY_ARCH", arch)
	os.Setenv("CMDDY_VERSION", version)
	// Expand ${CMDDY_*} everywhere (nfpm itself expands only some fields).
	raw, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	cfg, err := nfpm.ParseWithEnvMapping(strings.NewReader(os.ExpandEnv(string(raw))), os.Getenv)
	if err != nil {
		return err
	}
	info, err := cfg.Get(packager)
	if err != nil {
		return err
	}
	info = nfpm.WithDefaults(info)
	if err := nfpm.Validate(info); err != nil {
		return err
	}
	pkger, err := nfpm.Get(packager)
	if err != nil {
		return err
	}
	name := pkger.ConventionalFileName(info)
	if openwrt != "" {
		tmp, err := os.MkdirTemp("", "cmddy-openwrt-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		for _, s := range []*string{&info.Scripts.PreInstall, &info.APK.Scripts.PreUpgrade} {
			if *s, err = fillScript(*s, tmp, openwrt); err != nil {
				return err
			}
		}
		name = fmt.Sprintf("%s_%s_openwrt-%s.%s", info.Name, version, openwrt, packager)
	}
	info.Target = filepath.Join(out, name)
	f, err := os.Create(info.Target)
	if err != nil {
		return err
	}
	if err := pkger.Package(info, f); err != nil {
		f.Close()
		os.Remove(info.Target)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Println("wrote", info.Target)
	return nil
}

// fillScript copies the script at path into dir with @OPENWRT_ARCH@ and @OPENWRT_MATCH@
// filled in for CPU family cpu, and returns the copy's path.
func fillScript(path, dir, cpu string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	r := strings.NewReplacer("@OPENWRT_ARCH@", cpu, "@OPENWRT_MATCH@", openwrtCPUs[cpu])
	dst := filepath.Join(dir, filepath.Base(path))
	return dst, os.WriteFile(dst, []byte(r.Replace(string(b))), 0o755)
}
