package plugins

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/safehttp"
)

// CaddyModule is the Go module every Caddy executable is built from.
const CaddyModule = "github.com/caddyserver/caddy/v2"

// MaxBinarySize caps an uploaded or downloaded Caddy executable.
const MaxBinarySize = 400 << 20

// OfficialDownloadURL is Caddy's download API (a standard build for an OS and CPU).
var OfficialDownloadURL = "https://caddyserver.com/api/download"

// Binary sources, taken from the file name tag (caddy_<tag>_<time>).
const (
	SourceBuild    = "build"
	SourceUpload   = "upload"
	SourceOfficial = "official"
)

// ErrNotCaddy is returned when a file is not a Caddy executable for this system.
var ErrNotCaddy = errors.New("not a Caddy executable for this system")

// elfMachines, peMachines and machoCPUs map GOARCH to executable header values.
var (
	elfMachines = map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64, "386": elf.EM_386, "arm": elf.EM_ARM,
		"riscv64": elf.EM_RISCV, "ppc64le": elf.EM_PPC64, "ppc64": elf.EM_PPC64, "s390x": elf.EM_S390, "loong64": elf.EM_LOONGARCH,
		"mips64le": elf.EM_MIPS, "mips64": elf.EM_MIPS, "mipsle": elf.EM_MIPS, "mips": elf.EM_MIPS}
	peMachines = map[string]uint16{"amd64": pe.IMAGE_FILE_MACHINE_AMD64, "arm64": pe.IMAGE_FILE_MACHINE_ARM64, "386": pe.IMAGE_FILE_MACHINE_I386, "arm": pe.IMAGE_FILE_MACHINE_ARMNT}
	machoCPUs  = map[string]macho.Cpu{"amd64": macho.CpuAmd64, "arm64": macho.CpuArm64}
)

// checkFormat verifies that path is an executable for goos/goarch (ELF, PE or Mach-O).
func checkFormat(path, goos, goarch string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil {
		return fmt.Errorf("%w: the file is too small", ErrNotCaddy)
	}
	want := goos + "/" + goarch
	switch {
	case bytes.Equal(magic, []byte("\x7fELF")):
		if goos == "windows" || goos == "darwin" {
			return fmt.Errorf("%w: it is a Linux/Unix (ELF) executable, this system is %s", ErrNotCaddy, want)
		}
		ef, err := elf.NewFile(f)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNotCaddy, err)
		}
		defer ef.Close()
		if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
			return fmt.Errorf("%w: the ELF file is not an executable", ErrNotCaddy)
		}
		if m, ok := elfMachines[goarch]; ok && ef.Machine != m {
			return fmt.Errorf("%w: it is built for %s, this system is %s", ErrNotCaddy, ef.Machine, want)
		}
	case magic[0] == 'M' && magic[1] == 'Z':
		if goos != "windows" {
			return fmt.Errorf("%w: it is a Windows executable, this system is %s", ErrNotCaddy, want)
		}
		pf, err := pe.NewFile(f)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNotCaddy, err)
		}
		defer pf.Close()
		if m, ok := peMachines[goarch]; ok && pf.Machine != m {
			return fmt.Errorf("%w: it is built for another CPU (machine 0x%x), this system is %s", ErrNotCaddy, pf.Machine, want)
		}
	default:
		if goos != "darwin" {
			return fmt.Errorf("%w: it is not a %s executable", ErrNotCaddy, want)
		}
		if ff, err := macho.NewFatFile(f); err == nil {
			defer ff.Close()
			for _, a := range ff.Arches {
				if c, ok := machoCPUs[goarch]; !ok || a.Cpu == c {
					return nil
				}
			}
			return fmt.Errorf("%w: the universal binary has no %s build", ErrNotCaddy, want)
		}
		mf, err := macho.NewFile(f)
		if err != nil {
			return fmt.Errorf("%w: it is not a macOS executable", ErrNotCaddy)
		}
		defer mf.Close()
		if c, ok := machoCPUs[goarch]; ok && mf.Cpu != c {
			return fmt.Errorf("%w: it is built for %s, this system is %s", ErrNotCaddy, mf.Cpu, want)
		}
	}
	return nil
}

// checkBuildInfo verifies from the embedded Go build information that the file is Caddy.
func checkBuildInfo(path string) (string, error) {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%w: it is not a Go program (Caddy is one)", ErrNotCaddy)
	}
	if bi.Main.Path == CaddyModule {
		return bi.Main.Version, nil
	}
	for _, d := range bi.Deps {
		if d.Path == CaddyModule {
			return d.Version, nil
		}
	}
	return "", fmt.Errorf("%w: it is a Go program but not built from %s", ErrNotCaddy, CaddyModule)
}

// ValidateCaddyBinary checks that path is a Caddy executable for this OS and CPU: the
// executable format and CPU, then the Go build information (it must be built from the
// Caddy module), and only then runs `caddy version`. It returns the version line.
func ValidateCaddyBinary(path string) (string, error) {
	if err := checkFormat(path, runtime.GOOS, runtime.GOARCH); err != nil {
		return "", err
	}
	modVer, err := checkBuildInfo(path)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", fmt.Errorf("%w: `caddy version` failed: %v", ErrNotCaddy, err)
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	switch {
	case strings.HasPrefix(line, "v2."), strings.HasPrefix(line, "(devel)"):
	case strings.HasPrefix(modVer, "v2."):
		// Caddy prints "unknown" when it can't work out its own version (a plain
		// `go install`); the build information names the Caddy module's version.
		line = modVer
	default:
		return "", fmt.Errorf("%w: unexpected `caddy version` output %q", ErrNotCaddy, line)
	}
	return line, nil
}

// InstallBinary saves src as a new Caddy executable in BinDir, named
// caddy_<source>_<time>, after ValidateCaddyBinary accepts it. Invalid files are removed.
func (m *Manager) InstallBinary(src io.Reader, source string) (BuiltBinary, string, error) {
	if source != SourceUpload && source != SourceOfficial {
		return BuiltBinary{}, "", fmt.Errorf("invalid source %q", source)
	}
	if err := os.MkdirAll(m.BinDir(), 0o755); err != nil {
		return BuiltBinary{}, "", err
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe" // Windows only runs files with an executable extension
	}
	tmp, err := os.CreateTemp(m.BinDir(), ".incoming-*"+ext)
	if err != nil {
		return BuiltBinary{}, "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after the rename
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(src, MaxBinarySize+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return BuiltBinary{}, "", fmt.Errorf("save the file: %w", err)
	}
	if n > MaxBinarySize {
		return BuiltBinary{}, "", fmt.Errorf("the file is larger than %d MB", MaxBinarySize>>20)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return BuiltBinary{}, "", err
	}
	version, err := ValidateCaddyBinary(tmpName)
	if err != nil {
		return BuiltBinary{}, "", err
	}
	// Names carry the time to the second; two installs in the same second take the next free one.
	at := time.Now()
	name := fmt.Sprintf("caddy_%s_%s%s", source, at.Format("20060102-150405"), ext)
	target := filepath.Join(m.BinDir(), name)
	for i := 0; fileExists(target) && i < 60; i++ {
		at = at.Add(time.Second)
		name = fmt.Sprintf("caddy_%s_%s%s", source, at.Format("20060102-150405"), ext)
		target = filepath.Join(m.BinDir(), name)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return BuiltBinary{}, "", err
	}
	return BuiltBinary{Name: name, Path: target, Size: n, BuiltAt: at, Plugins: []string{}, Source: source, SHA256: hex.EncodeToString(sum.Sum(nil))}, version, nil
}

// officialURL is the download API URL of a standard Caddy for this OS and CPU.
func officialURL() string {
	u := fmt.Sprintf("%s?os=%s&arch=%s", OfficialDownloadURL, runtime.GOOS, runtime.GOARCH)
	if runtime.GOARCH == "arm" {
		u += "&arm=7"
	}
	return u
}

// DownloadOfficial downloads a standard Caddy for this OS and CPU from caddyserver.com
// and installs it like an upload (validated, named caddy_official_<time>).
func (m *Manager) DownloadOfficial(ctx context.Context) (BuiltBinary, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, officialURL(), nil)
	if err != nil {
		return BuiltBinary{}, "", err
	}
	resp, err := safehttp.Client(10 * time.Minute).Do(req)
	if err != nil {
		return BuiltBinary{}, "", fmt.Errorf("download Caddy: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return BuiltBinary{}, "", fmt.Errorf("download Caddy: HTTP %d from %s", resp.StatusCode, OfficialDownloadURL)
	}
	return m.InstallBinary(resp.Body, SourceOfficial)
}

// ModulesOf runs `list-modules` on a Caddy executable.
func ModulesOf(path string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, "list-modules")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("run %s list-modules: %w (%s)", filepath.Base(path), err, strings.TrimSpace(stderr.String()))
	}
	return ParseModulesOutput(stdout.String()), nil
}
