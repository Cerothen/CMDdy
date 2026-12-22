package plugins

import (
	"fmt"
	"strings"

	"github.com/Cerothen/CMDdy/internal/buildmem"
)

// BuildSteps is the number of stages BuildProgress reports.
const BuildSteps = 6

// BuildProgress reads a (possibly partial) build log and returns the current stage
// (1..BuildSteps) and a short label. xcaddy gives no percentage, so the stage comes
// from the markers our toolchain setup and xcaddy print as they go.
func BuildProgress(log string) (step int, label string) {
	// xcaddy's own output starts after the header BuildLive prints before running it;
	// "go: downloading" lines before that belong to the xcaddy install.
	run := ""
	if i := strings.Index(log, "\nWorkdir: "); i >= 0 {
		run = log[i:]
	}
	switch {
	case strings.Contains(log, "\nCleaning up build files"):
		return 6, "Cleaning up build files"
	case strings.Contains(run, buildmem.LowMemMarker):
		return 5, "Compiling Caddy (low-memory retry)"
	case strings.Contains(run, "Build environment ready") || strings.Contains(run, "[INFO] Building Caddy"):
		return 5, "Compiling Caddy"
	case strings.Contains(run, "Pinning versions") || strings.Contains(run, "go: downloading"):
		if n := strings.Count(run, "go: downloading"); n > 0 {
			return 4, fmt.Sprintf("Downloading Caddy and plugin modules (%d so far)", n)
		}
		return 4, "Downloading Caddy and plugin modules"
	case run != "":
		return 3, "Setting up the build"
	case strings.Contains(log, "xcaddy was not found"):
		return 2, "Installing xcaddy"
	case strings.Contains(log, "Extracting Go toolchain"):
		return 1, "Extracting the Go toolchain"
	case strings.Contains(log, "Downloading Go "):
		return 1, "Downloading the Go toolchain (about 75 MB)"
	}
	return 1, "Preparing the Go toolchain"
}

// AgentBuildSteps is the number of stages AgentBuildProgress reports.
const AgentBuildSteps = 4

// AgentBuildProgress reads a (possibly partial) port agent build log and returns the
// current stage (1..AgentBuildSteps) and a short label.
func AgentBuildProgress(log string) (step int, label string) {
	switch {
	case strings.Contains(log, "\nBuilt "):
		return 4, "Built"
	case strings.Contains(log, buildmem.LowMemMarker):
		return 3, "Compiling the agent (low-memory retry)"
	case strings.Contains(log, "Building cmddy-port-agent"):
		if n := strings.Count(log, "go: downloading"); n > 0 {
			return 2, fmt.Sprintf("Downloading modules (%d so far)", n)
		}
		return 3, "Compiling the agent"
	case strings.Contains(log, "Downloading Go "), strings.Contains(log, "Extracting Go toolchain"):
		return 1, "Downloading the Go toolchain"
	}
	return 1, "Preparing the Go toolchain"
}
