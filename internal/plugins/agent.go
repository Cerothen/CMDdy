package plugins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Cerothen/CMDdy/internal/buildmem"
)

// AgentBuild describes one cmddy-port-agent build.
type AgentBuild struct {
	GOOS, GOARCH string
	Version      string // CMDdy version, shown by the agent
	Config       string // portagent.EncodeConfig output compiled in ("" = SSH-controlled agent)
	Output       string // file to write
	UPX          bool   // compress with upx when it is installed
}

// SetAgentSource gives the manager the embedded agent source (go.mod, go.sum and the
// agent's packages).
func (m *Manager) SetAgentSource(src fs.FS) {
	h := sha256.New()
	var files []string
	_ = fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	for _, f := range files {
		b, _ := fs.ReadFile(src, f)
		fmt.Fprintf(h, "%s %d\n", f, len(b))
		h.Write(b)
	}
	m.mu.Lock()
	m.agentSrc = src
	m.agentHash = hex.EncodeToString(h.Sum(nil))[:12]
	m.mu.Unlock()
}

// AgentSourceHash identifies the agent source, so cached builds of older code are not used.
func (m *Manager) AgentSourceHash() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.agentHash
}

// AgentDir is where agent builds are kept (inside BuildDir, so backups leave them out).
func (m *Manager) AgentDir() string { return filepath.Join(m.BuildDir(), "agents") }

// extractAgentSource writes the source into BuildDir/agent-src/<hash>.
func (m *Manager) extractAgentSource() (string, error) {
	m.mu.Lock()
	src, hash := m.agentSrc, m.agentHash
	m.mu.Unlock()
	if src == nil {
		return "", errors.New("this CMDdy build has no agent source")
	}
	root := filepath.Join(m.BuildDir(), "agent-src")
	dir := filepath.Join(root, hash)
	if dirExists(dir) {
		return dir, nil
	}
	_ = os.RemoveAll(root) // older sources
	tmp := dir + ".tmp"
	_ = os.RemoveAll(tmp)
	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(tmp, filepath.FromSlash(p))
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
	if err == nil {
		err = os.Rename(tmp, dir)
	}
	if err != nil {
		_ = os.RemoveAll(tmp)
		return "", err
	}
	return dir, nil
}

// configOverlay adds a source file with the agent's settings to a build through go's
// -overlay. They hold private keys: as -ldflags they would show in the process list.
func configOverlay(tmp, src, config string) (file string, cleanup func(), err error) {
	dir, err := os.MkdirTemp(tmp, "agent-config-") // readable by CMDdy's user only
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	code := filepath.Join(dir, "config.go")
	list, err := json.Marshal(map[string]map[string]string{"Replace": {
		filepath.Join(src, "cmd", "cmddy-port-agent", "embedded_config.go"): code}})
	file = filepath.Join(dir, "overlay.json")
	if err = errors.Join(err,
		os.WriteFile(code, []byte("package main\n\nfunc init() { embedded = "+strconv.Quote(config)+" }\n"), 0o600),
		os.WriteFile(file, list, 0o600)); err != nil {
		cleanup()
		return "", nil, err
	}
	return file, cleanup, nil
}

// BuildAgent cross-compiles cmddy-port-agent. It uses the same Go toolchain as Caddy
// builds and retries once in low-memory mode when the first attempt fails on a small host.
func (m *Manager) BuildAgent(ctx context.Context, b AgentBuild, out io.Writer) error {
	m.agentMu.Lock()
	defer m.agentMu.Unlock()
	for _, d := range []string{m.BuildDir(), filepath.Join(m.BuildDir(), "tmp"), filepath.Dir(b.Output)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	goBin, goRoot, err := m.ensureGo(out)
	if err != nil {
		return fmt.Errorf("prepare Go toolchain: %w", err)
	}
	dir, err := m.extractAgentSource()
	if err != nil {
		return err
	}
	env := m.goEnv(goRoot)
	env = setEnv(env, "GOOS", b.GOOS)
	env = setEnv(env, "GOARCH", b.GOARCH)
	switch b.GOARCH {
	case "arm":
		env = setEnv(env, "GOARM", "6") // also runs on ARMv7
	case "mips", "mipsle":
		env = setEnv(env, "GOMIPS", "softfloat") // most routers have no FPU
	}
	ld := "-s -w -X main.version=" + b.Version
	var overlay []string
	if b.Config != "" {
		o, cleanup, err := configOverlay(filepath.Join(m.BuildDir(), "tmp"), dir, b.Config)
		if err != nil {
			return err
		}
		defer cleanup()
		overlay = []string{"-overlay", o}
	}
	tmpOut := b.Output + ".tmp"
	fmt.Fprintf(out, "Building cmddy-port-agent %s for %s/%s with %s\n", b.Version, b.GOOS, b.GOARCH, goBin)
	log := &strings.Builder{}
	w := io.MultiWriter(out, log)
	err = buildmem.Run(ctx, out, env, log.String, func(ctx context.Context, env []string, low bool) error {
		args := append([]string{"build", "-trimpath", "-ldflags", ld, "-o", tmpOut}, overlay...)
		if low {
			args = append(args, buildmem.LowMemBuildArgs()...)
		}
		args = append(args, "./cmd/cmddy-port-agent")
		cmd := exec.CommandContext(ctx, goBin, args...)
		cmd.Dir = dir
		cmd.Env = env
		cmd.Stdout, cmd.Stderr = w, w
		return cmd.Run()
	})
	if err != nil {
		_ = os.Remove(tmpOut)
		return fmt.Errorf("agent build failed: %w", err)
	}
	if b.UPX {
		if upx, lerr := exec.LookPath("upx"); lerr == nil {
			c := exec.CommandContext(ctx, upx, "-q", "--best", tmpOut)
			c.Stdout, c.Stderr = out, out
			if err := c.Run(); err != nil {
				fmt.Fprintf(out, "upx could not compress this build (kept uncompressed): %v\n", err)
			}
		} else {
			fmt.Fprintln(out, "upx is not installed; the agent is not compressed")
		}
	}
	if err := os.Rename(tmpOut, b.Output); err != nil {
		return err
	}
	fmt.Fprintf(out, "Built %s\n", b.Output)
	return nil
}
