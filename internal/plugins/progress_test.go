package plugins

import (
	"strings"
	"testing"
)

func TestBuildProgress(t *testing.T) {
	const hdr = "Go: go\nWorkdir: /x\nOutput: /y\n\n"
	cases := []struct {
		log  string
		step int
		want string
	}{
		{"", 1, "Preparing"},
		{"Downloading Go 1.27 (about 75 MB) ...\n", 1, "Downloading the Go"},
		{"Downloading Go 1.27 ...\nExtracting Go toolchain ...\n", 1, "Extracting"},
		{"xcaddy was not found; installing\ngo: downloading github.com/caddyserver/xcaddy v0.4\n", 2, "Installing xcaddy"},
		{"xcaddy was not found\ngo: downloading a\n" + hdr, 3, "Setting up"},
		{hdr + "[INFO] Pinning versions\n", 4, "Downloading Caddy"},
		{hdr + "go: downloading a v1\ngo: downloading b v2\n", 4, "(2 so far)"},
		{hdr + "go: downloading a\n[INFO] Build environment ready\n[INFO] Building Caddy\n", 5, "Compiling"},
		{hdr + "[INFO] Building Caddy\n\nCleaning up build files ...\n", 6, "Cleaning up"},
		{hdr + "[INFO] Building Caddy\n\nRetrying in low-memory mode: the build failed\n", 5, "low-memory retry"},
	}
	for _, c := range cases {
		step, label := BuildProgress(c.log)
		if step != c.step || !strings.Contains(label, c.want) {
			t.Errorf("BuildProgress(%q) = %d %q, want %d containing %q", c.log, step, label, c.step, c.want)
		}
		if step < 1 || step > BuildSteps {
			t.Errorf("step %d out of range", step)
		}
	}
}

func TestBuildLock(t *testing.T) {
	m := New(nil, "go", "xcaddy", "caddy", t.TempDir())
	m.busy.Store(true)
	if !m.Building() {
		t.Fatal("Building() = false while busy")
	}
	if _, err := m.BuildLive(nil, false, nil); err != ErrBuildRunning {
		t.Fatalf("BuildLive while busy: %v, want ErrBuildRunning", err)
	}
	if _, err := m.CleanBuildFiles(false); err != ErrBuildRunning {
		t.Fatalf("CleanBuildFiles while busy: %v, want ErrBuildRunning", err)
	}
	if !m.Building() {
		t.Fatal("a refused call released the lock")
	}
}

func TestAgentBuildProgress(t *testing.T) {
	cases := []struct {
		log  string
		step int
		want string
	}{
		{"", 1, "Preparing"},
		{"Downloading Go 1.27 ...\n", 1, "Downloading the Go"},
		{"Building cmddy-port-agent v1 for linux/arm64 with go\ngo: downloading a v1\n", 2, "(1 so far)"},
		{"Building cmddy-port-agent v1 for linux/arm64 with go\n", 3, "Compiling"},
		{"Building cmddy-port-agent v1\n\nRetrying in low-memory mode: x\n", 3, "low-memory"},
		{"Building cmddy-port-agent v1\nBuilt /x/agent\n", 4, "Built"},
	}
	for _, c := range cases {
		step, label := AgentBuildProgress(c.log)
		if step != c.step || !strings.Contains(label, c.want) {
			t.Errorf("AgentBuildProgress(%q) = %d %q, want %d containing %q", c.log, step, label, c.step, c.want)
		}
	}
}
