package handlers

import (
	"bytes"
	"io"
	"net/http"
	"sync"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

// setupBuildOutputMax is how much of the build log the status endpoint returns (the tail).
const setupBuildOutputMax = 64 << 10

// setupBuildJob is the standard Caddy build the setup guide starts when no Caddy
// executable is available. It runs in the background; the guide polls its status.
type setupBuildJob struct {
	mu        sync.Mutex
	state     string // "" (never started), "running", "done", "failed"
	out       bytes.Buffer
	errMsg    string
	name      string
	activated bool
	// build runs the build (tests replace it); nil means a standard xcaddy build.
	build func(live io.Writer) (plugins.BuildResult, error)
}

// Write appends build output; it is the live writer handed to the build.
func (j *setupBuildJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.out.Write(p)
}

// activateBuild starts using a fresh build when no usable Caddy existed before it.
func (h *Handler) activateBuild(res plugins.BuildResult) bool {
	if h.CaddyAvailable() {
		return false
	}
	if err := h.db.SetCaddyBinary(res.Name); err != nil {
		return false
	}
	h.useBinary(res.Path)
	_ = h.audit.LogSystem("caddy_binary_auto", "No Caddy binary was available; using new build "+res.Name)
	go h.AutoStart()
	return true
}

func (h *Handler) setupBuildStatus() map[string]any {
	j := &h.setupBuild
	j.mu.Lock()
	defer j.mu.Unlock()
	out := j.out.String()
	if len(out) > setupBuildOutputMax {
		out = out[len(out)-setupBuildOutputMax:]
	}
	state := j.state
	if state == "" {
		state = "idle"
	}
	return map[string]any{
		"state":           state,
		"output":          out,
		"error":           j.errMsg,
		"name":            j.name,
		"activated":       j.activated,
		"caddy_available": h.CaddyAvailable(),
	}
}

// GET /api/setup/caddy-build (admin): progress of the setup guide's Caddy build.
func (h *Handler) handleSetupBuildStatus(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.setupBuildStatus())
}

// POST /api/setup/caddy-build (admin): build and use a standard Caddy (no plugins) when
// none is available. Starting it again while it runs just returns the current status;
// after a failure it starts a new attempt.
func (h *Handler) handleSetupBuildStart(w http.ResponseWriter, r *http.Request) {
	j := &h.setupBuild
	j.mu.Lock()
	if j.state == "running" {
		j.mu.Unlock()
		middleware.JSONResponse(w, http.StatusOK, h.setupBuildStatus())
		return
	}
	if h.CaddyAvailable() {
		j.mu.Unlock()
		middleware.JSONResponse(w, http.StatusOK, h.setupBuildStatus())
		return
	}
	j.state, j.errMsg, j.name, j.activated = "running", "", "", false
	j.out.Reset()
	j.out.WriteString("Preparing the Go toolchain and running xcaddy. The first build may also download Go (about 75 MB)...\n")
	build := j.build
	j.mu.Unlock()
	if build == nil {
		build = func(live io.Writer) (plugins.BuildResult, error) { return h.plugins.BuildLive(nil, true, live) }
	}

	h.auditLog(r, "caddy_build", "Setup guide: building a standard Caddy")
	go func() {
		res, err := build(j)
		activated := false
		if err == nil {
			activated = h.activateBuild(res)
			_ = h.audit.LogSystem("caddy_build_complete", "Setup guide: Caddy built: "+res.Path)
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		if err != nil {
			j.state, j.errMsg = "failed", "Build failed: "+err.Error()
			return
		}
		j.state, j.name, j.activated = "done", res.Name, activated
	}()
	middleware.JSONResponse(w, http.StatusAccepted, h.setupBuildStatus())
}
