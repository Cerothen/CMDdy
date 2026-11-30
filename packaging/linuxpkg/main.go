// Command linuxpkg builds the RPM, Arch Linux and Alpine packages of CMDdy with nfpm,
// from packaging/linux/nfpm.yaml. It is its own Go module so the packaging libraries
// stay out of CMDdy's dependencies. build.sh runs it from the source folder:
//
//	go run -C packaging/linuxpkg . -root ../.. -bin dist/cmddy-linux-amd64 -arch amd64 \
//	    -version 2026.11.30 -packager rpm -out dist/
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/goreleaser/nfpm/v2"
	_ "github.com/goreleaser/nfpm/v2/apk"
	_ "github.com/goreleaser/nfpm/v2/arch"
	_ "github.com/goreleaser/nfpm/v2/rpm"
)

func main() {
	root := flag.String("root", ".", "CMDdy source folder")
	bin := flag.String("bin", "", "linux executable, relative to -root")
	arch := flag.String("arch", "amd64", "amd64 or arm64")
	version := flag.String("version", "", "package version")
	packager := flag.String("packager", "rpm", "rpm, archlinux or apk")
	out := flag.String("out", "dist", "output folder, relative to -root")
	flag.Parse()
	if err := run(*root, *bin, *arch, *version, *packager, *out); err != nil {
		fmt.Fprintln(os.Stderr, "linuxpkg:", err)
		os.Exit(1)
	}
}

func run(root, bin, arch, version, packager, out string) error {
	if bin == "" || version == "" {
		return fmt.Errorf("-bin and -version are required")
	}
	if err := os.Chdir(root); err != nil {
		return err
	}
	os.Setenv("CMDDY_BIN", bin)
	os.Setenv("CMDDY_ARCH", arch)
	os.Setenv("CMDDY_VERSION", version)
	// Expand ${CMDDY_*} everywhere (nfpm itself expands only some fields).
	raw, err := os.ReadFile("packaging/linux/nfpm.yaml")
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
	info.Target = filepath.Join(out, pkger.ConventionalFileName(info))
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
