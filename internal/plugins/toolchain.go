package plugins

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/safehttp"
)

// xcaddyModule is used with `go run` when no xcaddy executable can be found.
const xcaddyModule = "github.com/caddyserver/xcaddy/cmd/xcaddy@latest"

// Toolchain describes the Go and xcaddy executables used for custom Caddy builds.
type Toolchain struct {
	GoBin        string `json:"go_bin"`
	GoSource     string `json:"go_source"`
	GoRoot       string `json:"go_root,omitempty"`
	GoVersion    string `json:"go_version,omitempty"`
	Managed      bool   `json:"managed"`
	Target       string `json:"target"` // GOOS/GOARCH that builds produce
	XcaddyBin    string `json:"xcaddy_bin"`
	XcaddySource string `json:"xcaddy_source"`
	Ready        bool   `json:"ready"`
	Note         string `json:"note,omitempty"`
	Problem      string `json:"problem,omitempty"`
	BuildDir     string `json:"build_dir"`
	BinDir       string `json:"bin_dir"`
}

func exeName(name string) string {
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		return name + ".exe"
	}
	return name
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// BuildDir holds everything a build needs: the managed Go toolchain, caches and temp files.
func (m *Manager) BuildDir() string { return filepath.Join(m.dataDir, "build") }

// BinDir holds custom-built Caddy binaries.
func (m *Manager) BinDir() string { return filepath.Join(m.dataDir, "bin") }

func (m *Manager) managedGoRoot() string { return filepath.Join(m.BuildDir(), "go") }

// findTool resolves a configured tool path, falling back to the data directory and PATH.
func (m *Manager) findTool(configured, name string, extra func() []string) (string, string) {
	configured = strings.TrimSpace(configured)
	bare := configured == "" || configured == name || configured == exeName(name)
	if !bare {
		if fileExists(configured) {
			return configured, "config.yaml"
		}
		if p, err := exec.LookPath(configured); err == nil {
			return p, "config.yaml"
		}
	}
	if m.dataDir != "" {
		if p := filepath.Join(m.dataDir, exeName(name)); fileExists(p) {
			return p, "data directory"
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		return p, "PATH"
	}
	if extra != nil {
		for _, p := range extra() {
			if p != "" && fileExists(p) {
				return p, "default location"
			}
		}
	}
	return "", ""
}

func goCandidates() []string {
	var c []string
	if root := os.Getenv("GOROOT"); root != "" {
		c = append(c, filepath.Join(root, "bin", exeName("go")))
	}
	if runtime.GOOS == "windows" {
		for _, env := range []string{"ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"} {
			if pf := os.Getenv(env); pf != "" {
				c = append(c, filepath.Join(pf, "Go", "bin", "go.exe"))
			}
		}
		c = append(c, `C:\Go\bin\go.exe`)
		if home, err := os.UserHomeDir(); err == nil {
			c = append(c, filepath.Join(home, "sdk", "go", "bin", "go.exe"), filepath.Join(home, "scoop", "shims", "go.exe"))
		}
	} else {
		c = append(c, "/usr/local/go/bin/go", "/usr/lib/go/bin/go", "/opt/homebrew/bin/go", "/snap/bin/go")
	}
	return c
}

func runQuiet(env []string, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	if env != nil {
		cmd.Env = env
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// goRootOf asks a Go binary for its GOROOT. A bare go.exe copied out of a Go install has
// no GOROOT ("binary is trimmed and GOROOT is not set") and cannot build anything.
func goRootOf(goBin string) (string, bool) {
	env := withoutEnv(os.Environ(), "GOROOT")
	out, err := runQuiet(env, goBin, "env", "GOROOT")
	root := strings.TrimSpace(out)
	if err != nil || root == "" || !dirExists(filepath.Join(root, "src", "runtime")) {
		return "", false
	}
	return root, true
}

func withoutEnv(env []string, keys ...string) []string {
	out := make([]string, 0, len(env))
outer:
	for _, kv := range env {
		k := strings.SplitN(kv, "=", 2)[0]
		for _, key := range keys {
			if strings.EqualFold(k, key) {
				continue outer
			}
		}
		out = append(out, kv)
	}
	return out
}

func setEnv(env []string, key, val string) []string {
	return append(withoutEnv(env, key), key+"="+val)
}

// ResolveToolchain reports which Go and xcaddy a build would use, without downloading.
func (m *Manager) ResolveToolchain() Toolchain {
	m.mu.Lock()
	goCfg, xcCfg := m.goBin, m.xcaddyBin
	m.mu.Unlock()

	tc := Toolchain{BuildDir: m.BuildDir(), BinDir: m.BinDir(), Ready: true}
	found, source := m.findTool(goCfg, "go", goCandidates)
	managedGo := filepath.Join(m.managedGoRoot(), "bin", exeName("go"))
	switch {
	case found != "":
		if root, ok := goRootOf(found); ok {
			tc.GoBin, tc.GoSource, tc.GoRoot = found, source, root
		} else if fileExists(managedGo) {
			tc.GoBin, tc.GoSource, tc.GoRoot, tc.Managed = managedGo, "self-contained (data/build/go)", m.managedGoRoot(), true
			tc.Note = fmt.Sprintf("%s is a standalone go binary without its Go installation (GOROOT), so the self-contained toolchain is used instead.", found)
		} else {
			tc.GoSource = "self-contained (downloaded on first build)"
			tc.Managed = true
			tc.Note = fmt.Sprintf("%s is a standalone go binary without its Go installation (GOROOT). The first build downloads a complete Go toolchain (about 75 MB) into data/build/go from proxy.golang.org.", found)
		}
	case fileExists(managedGo):
		tc.GoBin, tc.GoSource, tc.GoRoot, tc.Managed = managedGo, "self-contained (data/build/go)", m.managedGoRoot(), true
	default:
		tc.GoSource = "self-contained (downloaded on first build)"
		tc.Managed = true
		tc.Note = "Go was not found, so the first build downloads a complete Go toolchain (about 75 MB) into data/build/go from proxy.golang.org."
	}
	if tc.GoBin != "" {
		if v, err := runQuiet(m.goEnv(tc.GoRoot), tc.GoBin, "version"); err == nil {
			tc.GoVersion = strings.TrimSpace(v)
		}
	}
	tc.XcaddyBin, tc.XcaddySource = m.findTool(xcCfg, "xcaddy", func() []string {
		var c []string
		c = append(c, m.managedXcaddy())
		if home, err := os.UserHomeDir(); err == nil {
			c = append(c, filepath.Join(home, "go", "bin", exeName("xcaddy")))
		}
		return c
	})
	if tc.XcaddyBin == "" {
		tc.XcaddyBin = m.managedXcaddy()
		tc.XcaddySource = "self-contained (installed into data/build/tools on first build)"
	} else if tc.XcaddyBin == m.managedXcaddy() {
		tc.XcaddySource = "self-contained (data/build/tools)"
	}
	tc.Target = TargetPlatform()
	return tc
}

// goEnv returns the environment for running Go entirely out of <data>/build.
func (m *Manager) goEnv(goRoot string) []string {
	bd := m.BuildDir()
	env := withoutEnv(os.Environ(), "GOROOT", "GOFLAGS", "GOENV")
	if goRoot != "" {
		env = setEnv(env, "GOROOT", goRoot)
		// Put this Go first on PATH so xcaddy and child processes use the same toolchain.
		pathKey, cur := "PATH", ""
		for _, kv := range env {
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) == 2 && strings.EqualFold(parts[0], "PATH") {
				pathKey, cur = parts[0], parts[1]
			}
		}
		env = setEnv(env, pathKey, filepath.Join(goRoot, "bin")+string(os.PathListSeparator)+cur)
	}
	tmp := filepath.Join(bd, "tmp")
	env = setEnv(env, "GOPATH", filepath.Join(bd, "gopath"))
	env = setEnv(env, "GOMODCACHE", filepath.Join(bd, "gopath", "pkg", "mod"))
	env = setEnv(env, "GOCACHE", filepath.Join(bd, "cache"))
	env = setEnv(env, "GOTMPDIR", tmp)
	env = setEnv(env, "TMP", tmp)
	env = setEnv(env, "TEMP", tmp)
	env = setEnv(env, "TMPDIR", tmp)
	env = setEnv(env, "GOENV", "off")
	env = setEnv(env, "GOFLAGS", "-modcacherw") // lets cleanup delete the module cache
	env = setEnv(env, "GOTOOLCHAIN", "auto")
	env = setEnv(env, "CGO_ENABLED", "0")
	// Always build Caddy for the platform CMDdy itself runs on.
	env = setEnv(env, "GOOS", runtime.GOOS)
	env = setEnv(env, "GOARCH", runtime.GOARCH)
	env = withoutEnv(env, "GOARM")
	env = withoutEnv(env, "GOAMD64")
	env = setEnv(env, "GOBIN", filepath.Join(bd, "tools"))
	return env
}

func goProxyBase() string {
	for _, p := range strings.Split(os.Getenv("GOPROXY"), ",") {
		p = strings.TrimSpace(strings.Split(p, "|")[0])
		if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
			return strings.TrimRight(p, "/")
		}
	}
	return "https://proxy.golang.org"
}

type goVer struct {
	raw   string
	parts [3]int
}

// parseToolchainVersion parses module versions like v0.0.1-go1.27.4.windows-amd64.
func parseToolchainVersion(v, suffix string) (goVer, bool) {
	if !strings.HasPrefix(v, "v0.0.1-go") || !strings.HasSuffix(v, "."+suffix) {
		return goVer{}, false
	}
	core := strings.TrimSuffix(strings.TrimPrefix(v, "v0.0.1-go"), "."+suffix)
	nums := strings.Split(core, ".")
	if len(nums) < 2 || len(nums) > 3 {
		return goVer{}, false
	}
	gv := goVer{raw: v}
	for i, n := range nums {
		x, err := strconv.Atoi(n)
		if err != nil {
			return goVer{}, false // skips rc/beta versions such as 1.28rc1
		}
		gv.parts[i] = x
	}
	return gv, true
}

// provisionGo downloads the latest stable Go toolchain for this OS into <data>/build/go.
func (m *Manager) provisionGo(log io.Writer) (string, error) {
	base := goProxyBase()
	suffix := runtime.GOOS + "-" + runtime.GOARCH
	client := safehttp.Client(15 * time.Minute)

	fmt.Fprintf(log, "Looking up the latest Go toolchain on %s ...\n", base)
	resp, err := client.Get(base + "/golang.org/toolchain/@v/list")
	if err != nil {
		return "", fmt.Errorf("list Go toolchains: %w", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("list Go toolchains: HTTP %d", resp.StatusCode)
	}
	var vers []goVer
	for _, line := range strings.Split(string(body), "\n") {
		if gv, ok := parseToolchainVersion(strings.TrimSpace(line), suffix); ok {
			vers = append(vers, gv)
		}
	}
	if len(vers) == 0 {
		return "", fmt.Errorf("no Go toolchain published for %s", suffix)
	}
	sort.Slice(vers, func(i, j int) bool {
		for k := 0; k < 3; k++ {
			if vers[i].parts[k] != vers[j].parts[k] {
				return vers[i].parts[k] < vers[j].parts[k]
			}
		}
		return false
	})
	latest := vers[len(vers)-1].raw

	if err := os.MkdirAll(m.BuildDir(), 0o755); err != nil {
		return "", err
	}
	zipPath := filepath.Join(m.BuildDir(), "go-toolchain.zip")
	fmt.Fprintf(log, "Downloading Go %s (about 75 MB) ...\n", strings.TrimPrefix(strings.TrimSuffix(latest, "."+suffix), "v0.0.1-go"))
	resp, err = client.Get(fmt.Sprintf("%s/golang.org/toolchain/@v/%s.zip", base, latest))
	if err != nil {
		return "", fmt.Errorf("download Go: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download Go: HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(zipPath)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return "", fmt.Errorf("download Go: %w", err)
	}
	f.Close()
	defer os.Remove(zipPath)
	if err := verifyModuleZip(log, zipPath, "golang.org/toolchain", latest); err != nil {
		return "", err
	}

	fmt.Fprintln(log, "Extracting Go toolchain ...")
	staging := m.managedGoRoot() + ".partial"
	_ = os.RemoveAll(staging)
	if err := extractToolchain(zipPath, staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	_ = os.RemoveAll(m.managedGoRoot())
	if err := os.Rename(staging, m.managedGoRoot()); err != nil {
		return "", err
	}
	goBin := filepath.Join(m.managedGoRoot(), "bin", exeName("go"))
	if !fileExists(goBin) {
		return "", fmt.Errorf("downloaded toolchain has no %s", goBin)
	}
	fmt.Fprintf(log, "Go installed at %s\n\n", m.managedGoRoot())
	return goBin, nil
}

func extractToolchain(zipPath, dest string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open toolchain zip: %w", err)
	}
	defer zr.Close()
	cleanDest := filepath.Clean(dest) + string(os.PathSeparator)
	for _, zf := range zr.File {
		// Entries look like golang.org/toolchain@v0.0.1-go1.27.4.windows-amd64/bin/go.exe
		i := strings.Index(zf.Name, "@")
		if i < 0 {
			continue
		}
		j := strings.Index(zf.Name[i:], "/")
		if j < 0 {
			continue
		}
		rest := zf.Name[i+j+1:]
		if rest == "" {
			continue
		}
		target := filepath.Join(dest, filepath.FromSlash(rest))
		if !strings.HasPrefix(target, cleanDest) {
			return fmt.Errorf("unsafe path in toolchain zip: %s", zf.Name)
		}
		if zf.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(rest, "bin/") || strings.HasPrefix(rest, "pkg/tool/") {
			mode = 0o755
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		rc.Close()
		if err = errors.Join(err, out.Close()); err != nil {
			return err
		}
	}
	return nil
}

// TargetPlatform is the GOOS/GOARCH that builds produce (the one this program runs on).
func TargetPlatform() string { return runtime.GOOS + "/" + runtime.GOARCH }

// managedXcaddy is where a self-installed xcaddy lives.
func (m *Manager) managedXcaddy() string {
	return filepath.Join(m.BuildDir(), "tools", exeName("xcaddy"))
}

// ensureXcaddy returns an xcaddy executable, installing one into data/build/tools when none is found.
func (m *Manager) ensureXcaddy(log io.Writer, goBin string, env []string) (string, error) {
	m.mu.Lock()
	xcCfg := m.xcaddyBin
	m.mu.Unlock()
	cands := func() []string {
		c := []string{m.managedXcaddy()}
		if home, err := os.UserHomeDir(); err == nil {
			c = append(c, filepath.Join(home, "go", "bin", exeName("xcaddy")))
		}
		return c
	}
	if found, _ := m.findTool(xcCfg, "xcaddy", cands); found != "" {
		return found, nil
	}
	fmt.Fprintf(log, "xcaddy was not found; installing %s into %s ...\n", xcaddyModule, filepath.Dir(m.managedXcaddy()))
	if err := os.MkdirAll(filepath.Dir(m.managedXcaddy()), 0o755); err != nil {
		return "", err
	}
	c := exec.Command(goBin, "install", xcaddyModule)
	c.Env = setEnv(env, "GOBIN", filepath.Dir(m.managedXcaddy()))
	c.Dir = m.BuildDir()
	c.Stdout, c.Stderr = log, log
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("install xcaddy: %w", err)
	}
	if !fileExists(m.managedXcaddy()) {
		return "", fmt.Errorf("xcaddy install finished but %s was not created", m.managedXcaddy())
	}
	return m.managedXcaddy(), nil
}

// ensureGo returns a Go binary with a valid GOROOT, downloading one when needed.
func (m *Manager) ensureGo(log io.Writer) (goBin, goRoot string, err error) {
	m.mu.Lock()
	goCfg := m.goBin
	m.mu.Unlock()
	if found, _ := m.findTool(goCfg, "go", goCandidates); found != "" {
		if root, ok := goRootOf(found); ok {
			return found, root, nil
		}
		fmt.Fprintf(log, "%s has no Go installation next to it (GOROOT); using the self-contained toolchain in data/build/go.\n", found)
	}
	managed := filepath.Join(m.managedGoRoot(), "bin", exeName("go"))
	if fileExists(managed) {
		if _, err := runQuiet(m.goEnv(m.managedGoRoot()), managed, "version"); err == nil {
			return managed, m.managedGoRoot(), nil
		}
		fmt.Fprintln(log, "The self-contained Go toolchain looks broken; downloading it again.")
	}
	bin, err := m.provisionGo(log)
	if err != nil {
		return "", "", err
	}
	return bin, m.managedGoRoot(), nil
}
