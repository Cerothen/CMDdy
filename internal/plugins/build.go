package plugins

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/buildmem"
)

// BuildResult describes a finished custom Caddy build.
type BuildResult struct {
	Output string `json:"output"`
	Name   string `json:"name"` // file name inside BinDir
	Path   string `json:"path"`
}

// BuiltBinary is a custom Caddy build stored in BinDir.
type BuiltBinary struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	BuiltAt time.Time `json:"built_at"`
	Plugins []string  `json:"plugins"` // short plugin names taken from the file name
	Source  string    `json:"source"`  // build, upload or official
	// SHA256 of an uploaded or downloaded file, to compare with a published checksum.
	SHA256 string `json:"sha256,omitempty"`
}

var (
	nonAlnum       = regexp.MustCompile(`[^a-z0-9]+`)
	majorVersionRe = regexp.MustCompile(`^v\d+$`)
	genericSubpkg  = map[string]bool{"http": true, "layer4": true, "l4": true, "caddy": true, "module": true, "modules": true, "plugin": true, "cmd": true}
)

// pluginShortName turns a module path into a short tag of at most 5 characters,
// e.g. github.com/mholt/caddy-l4 -> "l4", github.com/caddy-dns/cloudflare -> "cloud".
func pluginShortName(modulePath string) string {
	p := strings.ToLower(strings.TrimSpace(modulePath))
	if i := strings.Index(p, "@"); i >= 0 {
		p = p[:i]
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	// Skip major-version suffixes (/v2) and generic sub-packages (/http, /layer4) so
	// github.com/hslatman/caddy-crowdsec-bouncer/http becomes "crowd".
	i := len(parts) - 1
	for i > 0 && (majorVersionRe.MatchString(parts[i]) || genericSubpkg[parts[i]]) {
		i--
	}
	name := parts[i]
	for _, pre := range []string{"caddy-", "caddy_", "caddy"} {
		if strings.HasPrefix(name, pre) && len(name) > len(pre) {
			name = name[len(pre):]
			break
		}
	}
	name = nonAlnum.ReplaceAllString(name, "")
	if name == "" {
		name = "mod"
	}
	if len(name) > 5 {
		name = name[:5]
	}
	return name
}

// BinaryName builds caddy_<plugins hyphen separated>_<YYYYMMDD-HHmmss>[.exe].
func BinaryName(modules []string, at time.Time) string {
	var tags []string
	seen := map[string]bool{}
	for _, m := range modules {
		if strings.TrimSpace(m) == "" {
			continue
		}
		t := pluginShortName(m)
		if !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	name := "caddy_"
	if len(tags) > 0 {
		name += strings.Join(tags, "-") + "_"
	} else {
		name += "std_"
	}
	name += at.Format("20060102-150405")
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

var binNameRe = regexp.MustCompile(`^caddy_(.+)_(\d{8}-\d{6})(\.exe)?$`)

// ListBuiltBinaries returns custom builds in BinDir, newest first.
func (m *Manager) ListBuiltBinaries() []BuiltBinary {
	entries, err := os.ReadDir(m.BinDir())
	if err != nil {
		return []BuiltBinary{}
	}
	out := []BuiltBinary{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		mt := binNameRe.FindStringSubmatch(e.Name())
		if mt == nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		b := BuiltBinary{Name: e.Name(), Path: filepath.Join(m.BinDir(), e.Name()), Size: info.Size(), BuiltAt: info.ModTime()}
		if t, err := time.ParseInLocation("20060102-150405", mt[2], time.Local); err == nil {
			b.BuiltAt = t
		}
		b.Source, b.Plugins = SourceBuild, []string{}
		switch mt[1] {
		case "std":
		case SourceUpload, SourceOfficial:
			b.Source = mt[1]
		default:
			b.Plugins = strings.Split(mt[1], "-")
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BuiltAt.After(out[j].BuiltAt) })
	return out
}

// BuiltBinaryPath returns the full path of a build in BinDir, or "" if the name is invalid.
func (m *Manager) BuiltBinaryPath(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	if !binNameRe.MatchString(name) {
		return ""
	}
	return filepath.Join(m.BinDir(), name)
}

// DeleteBuiltBinary removes a build from BinDir.
func (m *Manager) DeleteBuiltBinary(name string) error {
	p := m.BuiltBinaryPath(name)
	if p == "" {
		return fmt.Errorf("invalid binary name")
	}
	return os.Remove(p)
}

// Build compiles a custom Caddy with xcaddy into BinDir. Everything the build needs
// (Go toolchain if missing, module cache, build cache, temp files) lives in BuildDir;
// with cleanup the caches and temp files are deleted afterwards.
func (m *Manager) Build(modules []string, cleanup bool) (BuildResult, error) {
	return m.BuildLive(modules, cleanup, nil)
}

// BuildLive is Build that also copies the build log to live as it is written,
// so callers can show progress while xcaddy runs.
func (m *Manager) BuildLive(modules []string, cleanup bool, live io.Writer) (BuildResult, error) {
	if !m.busy.CompareAndSwap(false, true) {
		return BuildResult{}, ErrBuildRunning
	}
	defer m.busy.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancelBuild = cancel
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.cancelBuild = nil
		m.mu.Unlock()
		cancel()
	}()
	var buf bytes.Buffer
	var out io.Writer = &buf
	if live != nil {
		out = io.MultiWriter(&buf, live)
	}
	res := BuildResult{}

	for _, d := range []string{m.BuildDir(), filepath.Join(m.BuildDir(), "tmp"), m.BinDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			res.Output = buf.String()
			return res, fmt.Errorf("create %s: %w", d, err)
		}
	}

	goBin, goRoot, err := m.ensureGo(out)
	if err != nil {
		res.Output = buf.String()
		return res, fmt.Errorf("prepare Go toolchain: %w", err)
	}
	env := m.goEnv(goRoot)
	env = setEnv(env, "XCADDY_WHICH_GO", goBin)
	env = setEnv(env, "XCADDY_GO_BIN", goBin)
	env = setEnv(env, "XCADDY_SKIP_CLEANUP", "1") // a failed build is explained from its folder, removed below

	name := BinaryName(modules, time.Now())
	target := filepath.Join(m.BinDir(), name)
	args := []string{"build", "--output", target}
	for _, mod := range modules {
		if mod = strings.TrimSpace(mod); mod != "" {
			path, ver := mod, ""
			if at := strings.LastIndex(mod, "@"); at > 0 {
				path, ver = mod[:at], mod[at+1:]
			}
			if err := ValidateModule(path, ver); err != nil {
				res.Output = buf.String()
				return res, err
			}
			args = append(args, "--with", mod)
		}
	}

	if ctx.Err() != nil {
		res.Output = buf.String()
		return res, ErrBuildCancelled
	}
	xcBin, err := m.ensureXcaddy(out, goBin, env)
	if ctx.Err() != nil {
		res.Output = buf.String()
		return res, ErrBuildCancelled
	}
	xcaddyDesc := xcBin
	xcErr := err
	if xcErr != nil {
		fmt.Fprintf(out, "%v\nFalling back to go run %s\n", xcErr, xcaddyModule)
		xcaddyDesc = "go run " + xcaddyModule
	}
	fmt.Fprintf(out, "Go:      %s\nGOROOT:  %s\nxcaddy:  %s\nTarget:  %s\nWorkdir: %s\nOutput:  %s\n\n", goBin, goRoot, xcaddyDesc, TargetPlatform(), m.BuildDir(), target)
	err = buildmem.Run(ctx, out, env, buf.String, func(ctx context.Context, env []string, _ bool) error {
		_ = os.Remove(target)
		var cmd *exec.Cmd
		if xcErr != nil {
			cmd = exec.CommandContext(ctx, goBin, append([]string{"run", xcaddyModule}, args...)...)
		} else {
			cmd = exec.CommandContext(ctx, xcBin, args...)
		}
		cmd.WaitDelay = 10 * time.Second // don't hang on output pipes held by go's child processes
		cmd.Dir = filepath.Join(m.BuildDir(), "tmp")
		cmd.Env = env
		cmd.Stdout = out
		cmd.Stderr = out
		return cmd.Run()
	})

	var problem *BuildError
	if err != nil && ctx.Err() == nil {
		problem = diagnoseBuild(buf.String(), m.moduleGraph(goBin, env), modules, m.BuildDir())
	}
	for _, d := range m.xcaddyDirs() {
		_ = os.RemoveAll(d)
	}
	if cleanup {
		m.cleanBuildFiles(out, goBin, env)
	}
	if err != nil {
		_ = os.Remove(target)
		if ctx.Err() != nil {
			fmt.Fprintln(out, "\nBuild cancelled.")
			res.Output = buf.String()
			return res, ErrBuildCancelled
		}
		res.Output = buf.String()
		if problem != nil {
			return res, problem
		}
		return res, fmt.Errorf("xcaddy build failed: %w", err)
	}
	if !fileExists(target) {
		res.Output = buf.String()
		return res, fmt.Errorf("build finished but %s was not created", target)
	}
	fmt.Fprintf(out, "\nBuilt %s\n", target)
	res.Name, res.Path = name, target
	res.Output = buf.String()
	return res, nil
}

// cleanBuildFiles removes caches and temp files from BuildDir, keeping the Go toolchain.
func (m *Manager) cleanBuildFiles(out io.Writer, goBin string, env []string) {
	fmt.Fprintln(out, "\nCleaning up build files ...")
	c := exec.Command(goBin, "clean", "-cache", "-modcache")
	c.Env = env
	c.Dir = m.BuildDir()
	_ = c.Run()
	var freed []string
	for _, d := range []string{"tmp", "cache", "gopath"} {
		p := filepath.Join(m.BuildDir(), d)
		if dirExists(p) {
			if err := os.RemoveAll(p); err != nil {
				fmt.Fprintf(out, "  could not remove %s: %v\n", p, err)
				continue
			}
			freed = append(freed, d)
		}
	}
	if len(freed) > 0 {
		fmt.Fprintf(out, "  removed build/%s (the Go toolchain in build/go and xcaddy in build/tools are kept for the next build)\n", strings.Join(freed, ", build/"))
	}
}

// ErrBuildRunning is returned when a build or cleanup is started while another runs.
var ErrBuildRunning = errors.New("a Caddy build is already running")

// ErrBuildCancelled is returned by a build stopped with CancelBuild.
var ErrBuildCancelled = errors.New("the Caddy build was cancelled")

// CancelBuild stops the running build. It reports false when no build runs.
func (m *Manager) CancelBuild() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancelBuild == nil {
		return false
	}
	m.cancelBuild()
	return true
}

// Building reports whether a build or a build-file cleanup is running.
func (m *Manager) Building() bool { return m.busy.Load() }

// CleanBuildFiles is the on-demand version of the post-build cleanup.
// It refuses to run while a build is running.
func (m *Manager) CleanBuildFiles(includeToolchain bool) (string, error) {
	if !m.busy.CompareAndSwap(false, true) {
		return "", ErrBuildRunning
	}
	defer m.busy.Store(false)
	var out bytes.Buffer
	tc := m.ResolveToolchain()
	if tc.GoBin != "" {
		m.cleanBuildFiles(&out, tc.GoBin, m.goEnv(tc.GoRoot))
	} else {
		m.cleanBuildFiles(&out, "go", os.Environ())
	}
	if includeToolchain {
		if err := os.RemoveAll(m.managedGoRoot()); err == nil {
			fmt.Fprintln(&out, "  removed build/go (it will be downloaded again on the next build if needed)")
		}
		if err := os.RemoveAll(filepath.Dir(m.managedXcaddy())); err == nil {
			fmt.Fprintln(&out, "  removed build/tools (xcaddy is reinstalled on the next build if needed)")
		}
	}
	return out.String(), nil
}
