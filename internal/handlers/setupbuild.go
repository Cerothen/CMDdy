package handlers

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

// setupBuildOutputMax is how much of the build log the status endpoint returns (the tail).
const setupBuildOutputMax = 64 << 10

// buildJob is the one background Caddy build, started by the setup guide or the
// Build Center. Only one runs at a time; both pages poll its status.
type buildJob struct {
	mu        sync.Mutex
	state     string // "" (never started), "running", "done", "failed"
	source    string // "setup" or "build_center"
	out       bytes.Buffer
	errMsg    string
	name      string
	path      string
	activated bool
	cancelled bool
	// autoApply: switch to the build once it is done (Build Center); allowMissing lets
	// that switch leave out features whose plugins the build lacks.
	autoApply    bool
	allowMissing bool
	applyErr     string
	disabled     []caddyfile.MissingPlugin
	started      time.Time
	finished     time.Time
	// build runs the build (tests replace it); nil means an xcaddy build.
	build func(modules []string, cleanup bool, live io.Writer) (plugins.BuildResult, error)
}

// Write appends build output; it is the live writer handed to the build.
func (j *buildJob) Write(p []byte) (int, error) {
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

// startBuild starts a background build unless one is already running (then it
// returns false). The caller holds no lock.
func (h *Handler) startBuild(r *http.Request, source string, modules []string, cleanup bool, msg string, apply buildApply) bool {
	j := &h.buildJob
	j.mu.Lock()
	if j.state == "running" || h.plugins.Building() {
		j.mu.Unlock()
		return false
	}
	j.state, j.source, j.errMsg, j.name, j.path, j.activated, j.cancelled = "running", source, "", "", "", false, false
	j.autoApply, j.allowMissing, j.applyErr, j.disabled = apply.auto, apply.allowMissing, "", nil
	j.started, j.finished = time.Now(), time.Time{}
	j.out.Reset()
	j.out.WriteString("Preparing the Go toolchain and running xcaddy. The first build may also download Go (about 75 MB)...\n")
	build := j.build
	j.mu.Unlock()
	if build == nil {
		build = h.plugins.BuildLive
	}

	h.auditLog(r, "caddy_build", msg)
	go func() {
		res, err := build(modules, cleanup, j)
		activated, applyErr := false, ""
		var disabled []caddyfile.MissingPlugin
		if err == nil {
			activated = h.activateBuild(res)
			_ = h.audit.LogSystem("caddy_build_complete", "Caddy built: "+res.Path)
			if !activated && apply.auto {
				activated, disabled, applyErr = h.autoApplyBuild(res.Name, apply.allowMissing)
			}
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		j.finished = time.Now()
		if err != nil {
			if j.cancelled || errors.Is(err, plugins.ErrBuildCancelled) {
				j.state, j.errMsg = "cancelled", "The build was cancelled"
				return
			}
			j.state, j.errMsg = "failed", "Build failed: "+err.Error()
			// The reason ends the log too, below the cleanup.
			fmt.Fprintf(&j.out, "\n%s\n", j.errMsg)
			var be *plugins.BuildError
			if errors.As(err, &be) {
				for _, l := range be.Lines {
					fmt.Fprintf(&j.out, "  %s\n", l)
				}
			}
			return
		}
		j.state, j.name, j.path, j.activated, j.applyErr, j.disabled = "done", res.Name, res.Path, activated, applyErr, disabled
	}()
	return true
}

// buildApply says what to do with a finished build besides keeping it.
type buildApply struct {
	auto         bool
	allowMissing bool
}

// autoApplyBuild switches to a finished build and restarts a running Caddy on it. It
// returns whether the switch happened, the features it left out, and why it didn't.
func (h *Handler) autoApplyBuild(name string, allowMissing bool) (bool, []caddyfile.MissingPlugin, string) {
	res, err := h.selectBinary(name, true, allowMissing)
	if errors.Is(err, errLostPlugins) {
		names := make([]string, 0, len(res.lost))
		for _, m := range res.lost {
			names = append(names, m.Name)
		}
		return false, nil, "Not used automatically: it lacks plugins for " + strings.Join(names, ", ")
	}
	if err != nil {
		return false, nil, "Not used automatically: " + err.Error()
	}
	_ = h.audit.LogSystem("caddy_binary_select", "Build applied automatically: "+h.binarySwitchNote(name, res))
	return true, res.lost, ""
}

// buildModules lists the enabled Build Center plugins as xcaddy modules (path@version).
func (h *Handler) buildModules() ([]string, error) {
	plugs, err := h.plugins.ListPlugins()
	if err != nil {
		return nil, err
	}
	var modules []string
	for _, p := range plugs {
		if p.Enabled {
			mod := p.ModulePath
			if p.Version != "" {
				mod += "@" + p.Version
			}
			modules = append(modules, mod)
		}
	}
	return modules, nil
}

// buildRunning reports whether a background build is running.
func (h *Handler) buildRunning() bool {
	h.buildJob.mu.Lock()
	defer h.buildJob.mu.Unlock()
	return h.buildJob.state == "running" || h.plugins.Building()
}

// caddyBuildStatus is the state of the background build, with the current stage while it runs.
func (h *Handler) caddyBuildStatus() map[string]any {
	j := &h.buildJob
	j.mu.Lock()
	full := j.out.String()
	st := map[string]any{
		"state":       j.state,
		"source":      j.source,
		"error":       j.errMsg,
		"name":        j.name,
		"path":        j.path,
		"activated":   j.activated,
		"auto_apply":  j.autoApply,
		"apply_error": j.applyErr,
		"disabled":    j.disabled,
	}
	started, finished := j.started, j.finished
	j.mu.Unlock()

	if st["state"] == "" {
		st["state"] = "idle"
	}
	out := full
	if len(out) > setupBuildOutputMax {
		out = out[len(out)-setupBuildOutputMax:]
	}
	st["output"] = out
	st["caddy_available"] = h.CaddyAvailable()
	st["running"] = h.supervisor.Status().Running
	st["steps"] = plugins.BuildSteps
	if !started.IsZero() {
		end := finished
		if end.IsZero() {
			end = time.Now()
		}
		st["elapsed"] = int(end.Sub(started).Seconds())
	}
	if st["state"] == "running" {
		st["step"], st["stage"] = plugins.BuildProgress(full)
	}
	return st
}

// GET /api/setup/caddy-build and GET /api/plugins/build (admin): progress of the build.
func (h *Handler) handleBuildStatus(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.caddyBuildStatus())
}

// POST /api/setup/caddy-build (admin): build and use a standard Caddy (no plugins) when
// none is available. Starting it again while a build runs just returns the current
// status; after a failure it starts a new attempt.
func (h *Handler) handleSetupBuildStart(w http.ResponseWriter, r *http.Request) {
	if h.CaddyAvailable() || !h.startBuild(r, "setup", nil, true, "Setup guide: building a standard Caddy", buildApply{}) {
		middleware.JSONResponse(w, http.StatusOK, h.caddyBuildStatus())
		return
	}
	middleware.JSONResponse(w, http.StatusAccepted, h.caddyBuildStatus())
}

// POST /api/plugins/build (admin): build a custom Caddy with the enabled plugins in the
// background. Poll GET /api/plugins/build for progress. 409 while a build runs.
func (h *Handler) handleBuildCaddy(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Cleanup      *bool `json:"cleanup"`
		AutoApply    bool  `json:"auto_apply"`
		AllowMissing bool  `json:"allow_missing"`
	}{}
	_ = decodeJSON(r, &req)
	cleanup := req.Cleanup == nil || *req.Cleanup

	modules, err := h.buildModules()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	msg := fmt.Sprintf("Building custom Caddy with %d modules (cleanup: %v, auto apply: %v)", len(modules), cleanup, req.AutoApply)
	if !h.startBuild(r, "build_center", modules, cleanup, msg, buildApply{auto: req.AutoApply, allowMissing: req.AllowMissing}) {
		st := h.caddyBuildStatus()
		st["error"] = plugins.ErrBuildRunning.Error()
		middleware.JSONResponse(w, http.StatusConflict, st)
		return
	}
	middleware.JSONResponse(w, http.StatusAccepted, h.caddyBuildStatus())
}

// GET /api/plugins/build/check (admin): the configured features a build of the enabled
// plugins would leave out that the Caddy in use provides, to warn before building.
func (h *Handler) handleBuildCheck(w http.ResponseWriter, r *http.Request) {
	modules, err := h.buildModules()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	lost := []caddyfile.MissingPlugin{}
	if h.CaddyAvailable() {
		before := map[string]bool{}
		for _, m := range h.generator.MissingPlugins() {
			before[m.Feature] = true
		}
		for _, m := range h.generator.MissingPluginsWith(caddyfile.FeaturesFromModules(modules)) {
			if !before[m.Feature] {
				lost = append(lost, m)
			}
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"missing": lost, "running": h.supervisor.Status().Running})
}

// POST /api/setup/complete (admin): the first-run setup wizard is finished (or its
// optional steps were skipped). Refused until a Caddy executable is available, since
// building the first Caddy is the one step that can't be skipped. Records it in the
// database so the wizard is not shown again.
func (h *Handler) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	if !h.CaddyAvailable() {
		middleware.ErrorResponse(w, http.StatusConflict, "add Caddy first (build, upload or download it): the first setup step can't be skipped")
		return
	}
	if !h.isInstalled() {
		if err := h.db.SetInstalled(true); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.auditLog(r, "setup_complete", "First-run setup wizard completed")
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]bool{"installed": true})
}

// isInstalled reports whether first-run setup is complete.
func (h *Handler) isInstalled() bool {
	v, _, _ := h.db.Installed()
	return v
}

// POST /api/plugins/build/cancel (admin): stop the running build. 409 when none runs.
func (h *Handler) handleCancelBuild(w http.ResponseWriter, r *http.Request) {
	j := &h.buildJob
	j.mu.Lock()
	running := j.state == "running"
	if running {
		j.cancelled = true
	}
	j.mu.Unlock()
	if !running || !h.plugins.CancelBuild() {
		middleware.ErrorResponse(w, http.StatusConflict, "no Caddy build is running")
		return
	}
	h.auditLog(r, "caddy_build_cancel", "Cancelled the running Caddy build")
	middleware.JSONResponse(w, http.StatusAccepted, h.caddyBuildStatus())
}
