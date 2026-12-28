package handlers

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/config"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

// binaryPathFor maps a selection ("" = config.yaml) to an executable path.
func (h *Handler) binaryPathFor(name string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return h.yamlCaddyBin(), nil
	}
	p := h.plugins.BuiltBinaryPath(name)
	if p == "" {
		return "", fmt.Errorf("invalid binary name %q", name)
	}
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("%s not found in %s", name, h.plugins.BinDir())
	}
	return p, nil
}

func (h *Handler) useBinary(path string) {
	h.supervisor.SetCaddyBin(path)
	h.plugins.SetCaddyBin(path)
}

// executableExists reports whether p names an existing file, or a command found on PATH.
func executableExists(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return true
	}
	if !strings.ContainsAny(p, `/\`) {
		if _, err := exec.LookPath(p); err == nil {
			return true
		}
	}
	return false
}

// executableProblem says why p can't be run by the account CMDdy runs as ("" = it can).
func executableProblem(p string) string {
	_, err := exec.LookPath(p)
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, fs.ErrPermission):
		who := "the account CMDdy runs as"
		if u, uerr := user.Current(); uerr == nil {
			who += " (" + u.Username + ")"
		}
		if _, serr := os.Stat(p); serr == nil {
			return fmt.Sprintf("%s is not executable for %s", p, who)
		}
		dir := filepath.Dir(p)
		for dir != filepath.Dir(dir) {
			if _, serr := os.Stat(dir); serr == nil {
				break
			}
			dir = filepath.Dir(dir)
		}
		return fmt.Sprintf("%s has no access to the folder %s, so it can't run %s", who, dir, p)
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, exec.ErrNotFound) && filepath.Base(p) != p: // Windows says "not found" for a full path too
		return p + " doesn't exist"
	case errors.Is(err, exec.ErrNotFound):
		return p + " was not found on the PATH"
	}
	return err.Error()
}

// yamlCaddyBin returns caddy_bin from config.yaml, read again when the file has changed.
func (h *Handler) yamlCaddyBin() string {
	h.yamlMu.Lock()
	defer h.yamlMu.Unlock()
	if h.configFile == "" {
		return h.yamlBin
	}
	st, err := os.Stat(h.configFile)
	if err != nil || (st.ModTime().Equal(h.yamlMod) && st.Size() == h.yamlSize) {
		return h.yamlBin
	}
	h.yamlMod, h.yamlSize = st.ModTime(), st.Size()
	cfg, err := config.Load(h.configFile, h.dataDir)
	if err != nil {
		log.Printf("reading caddy_bin again: %v", err)
		return h.yamlBin
	}
	config.ResolveBinaries(cfg, filepath.Dir(h.configFile), h.dataDir)
	h.yamlBin = cfg.CaddyBin
	return h.yamlBin
}

// CaddyAvailable reports whether the Caddy executable in use exists. When it doesn't but
// the caddy_bin now in config.yaml does, that one is used from then on.
func (h *Handler) CaddyAvailable() bool {
	if executableExists(h.supervisor.CaddyBin()) {
		return true
	}
	p := h.yamlCaddyBin()
	if !executableExists(p) {
		return false
	}
	h.adoptMu.Lock()
	defer h.adoptMu.Unlock()
	if h.supervisor.CaddyBin() != p {
		h.useBinary(p)
		_ = h.audit.LogSystem("caddy_binary_auto", "No Caddy binary was available; using caddy_bin from config.yaml: "+p)
		go h.AutoStart()
	}
	return true
}

// caddyRunProblem says why the Caddy in use can't work ("" = it can). Unlike caddyProblem it
// also runs `caddy version`, once for each version of the file.
func (h *Handler) caddyRunProblem() string {
	if p := h.caddyProblem(); p != "" {
		return p
	}
	bin, err := exec.LookPath(h.supervisor.CaddyBin())
	if err != nil {
		return err.Error()
	}
	st, err := os.Stat(bin)
	if err != nil {
		return err.Error()
	}
	id := fmt.Sprintf("%s %d %s", bin, st.Size(), st.ModTime())
	h.adoptMu.Lock()
	defer h.adoptMu.Unlock()
	if h.runsOK == id {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, bin, "version").Run(); err != nil {
		return fmt.Sprintf("%s does not run on this system: %v", bin, err)
	}
	h.runsOK = id
	return ""
}

// caddyProblem says why there is no usable Caddy executable ("" = there is one).
func (h *Handler) caddyProblem() string {
	if h.CaddyAvailable() {
		return executableProblem(h.supervisor.CaddyBin())
	}
	return executableProblem(h.yamlCaddyBin())
}

// ApplyBinarySelection switches to the build chosen in Global Settings (called at startup).
// When nothing usable is selected and the config.yaml binary is missing, the newest
// build in data/bin is used instead.
func (h *Handler) ApplyBinarySelection() {
	gs, err := h.db.GetGlobalSettings()
	if err != nil || gs == nil {
		return
	}
	if gs.CaddyBinary != "" {
		p, err := h.binaryPathFor(gs.CaddyBinary)
		if err == nil {
			h.useBinary(p)
			return
		}
		log.Printf("selected Caddy binary unavailable, using config.yaml caddy_bin: %v", err)
		_ = h.audit.LogSystem("caddy_binary_missing", err.Error()+"; falling back to config.yaml caddy_bin")
	}
	if executableExists(h.yamlCaddyBin()) {
		return
	}
	if bins := h.plugins.ListBuiltBinaries(); len(bins) > 0 {
		if err := h.db.SetCaddyBinary(bins[0].Name); err == nil {
			h.useBinary(bins[0].Path)
			_ = h.audit.LogSystem("caddy_binary_auto", "config.yaml caddy_bin not found; using newest build "+bins[0].Name)
		}
	}
}

func (h *Handler) handleListBinaries(w http.ResponseWriter, r *http.Request) {
	gs, _ := h.db.GetGlobalSettings()
	selected := ""
	if gs != nil {
		selected = gs.CaddyBinary
	}
	yamlBin := h.yamlCaddyBin()
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"current":          h.supervisor.CaddyBin(),
		"yaml_bin":         yamlBin,
		"yaml_bin_found":   executableExists(yamlBin),
		"yaml_bin_problem": executableProblem(yamlBin),
		"target":           plugins.TargetPlatform(),
		"selected":         selected,
		"bin_dir":          h.plugins.BinDir(),
		"binaries":         h.plugins.ListBuiltBinaries(),
	})
}

// binarySwitch is the result of selectBinary.
type binarySwitch struct {
	path      string
	restarted bool
	lost      []caddyfile.MissingPlugin
}

// errLostPlugins: the new binary lacks plugins that configured features need and the
// switch was not allowed to leave them out (selectBinary returns the list).
var errLostPlugins = errors.New("the new Caddy binary lacks plugins that configured features need")

// switchError is a failed switch; output is Caddy's output when there is any.
type switchError struct {
	status int
	msg    string
	output string
}

func (e *switchError) Error() string { return e.msg }

// selectBinary switches the Caddy executable to name ("" = config.yaml caddy_bin). With
// restart, a running Caddy is stopped and started again on the new binary (after
// validating the current Caddyfile with it); if the new binary fails, the previous one
// is restored. When the new binary lacks plugins that configured features need (and the
// current one has them), it returns errLostPlugins with them unless allowMissing; once
// allowed, a running Caddy gets a freshly generated Caddyfile that leaves them out.
func (h *Handler) selectBinary(name string, restart, allowMissing bool) (binarySwitch, error) {
	newPath, err := h.binaryPathFor(name)
	if err != nil {
		return binarySwitch{}, &switchError{status: http.StatusBadRequest, msg: err.Error()}
	}

	h.applyMu.Lock()
	defer h.applyMu.Unlock()

	oldPath := h.supervisor.CaddyBin()
	running := h.supervisor.Status().Running
	before := map[string]bool{}
	for _, m := range h.generator.MissingPlugins() {
		before[m.Feature] = true
	}
	h.useBinary(newPath)
	res := binarySwitch{path: newPath, lost: []caddyfile.MissingPlugin{}}
	for _, m := range h.generator.MissingPlugins() {
		if !before[m.Feature] {
			res.lost = append(res.lost, m)
		}
	}
	if len(res.lost) > 0 && !allowMissing {
		h.useBinary(oldPath)
		return res, errLostPlugins
	}

	if restart && running {
		if len(res.lost) > 0 {
			// The applied Caddyfile uses the lost plugins: regenerate it without them.
			_ = h.supervisor.Stop()
			if out, aerr := h.applyConfigLocked(true); aerr != nil {
				h.useBinary(oldPath)
				_ = h.supervisor.Start()
				return res, &switchError{status: http.StatusBadRequest, msg: "could not start Caddy with the new binary, switched back: " + aerr.Error(), output: out}
			}
		} else {
			if content, ok := h.appliedText(); ok {
				if out, verr := h.supervisor.Validate(content); verr != nil {
					h.useBinary(oldPath)
					return res, &switchError{status: http.StatusBadRequest, msg: "the new binary rejects the current Caddyfile: " + firstErrorLine(out, verr), output: out}
				}
			}
			_ = h.supervisor.Stop()
			if serr := h.supervisor.Start(); serr != nil {
				h.useBinary(oldPath)
				_ = h.supervisor.Start()
				return res, &switchError{status: http.StatusInternalServerError, msg: "could not start Caddy with the new binary, switched back: " + serr.Error()}
			}
		}
		res.restarted = true
	}
	if err := h.db.SetCaddyBinary(strings.TrimSpace(name)); err != nil {
		return res, &switchError{status: http.StatusInternalServerError, msg: err.Error()}
	}
	return res, nil
}

// binarySwitchNote describes a switch for the audit log.
func (h *Handler) binarySwitchNote(name string, res binarySwitch) string {
	label := name
	if label == "" {
		label = "config.yaml caddy_bin (" + filepath.Base(h.yamlCaddyBin()) + ")"
	}
	note := ""
	if len(res.lost) > 0 {
		names := make([]string, 0, len(res.lost))
		for _, m := range res.lost {
			names = append(names, m.Name)
		}
		note = "; features left out for lack of plugins: " + strings.Join(names, ", ")
	}
	return fmt.Sprintf("Caddy binary set to %s (restarted: %v)%s", label, res.restarted, note)
}

// handleSelectBinary (PUT /api/caddy/binary) switches the Caddy executable (see
// selectBinary). A switch that would leave features out is refused with 409 code
// "missing_plugins" listing them unless allow_missing is set.
func (h *Handler) handleSelectBinary(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		Restart      bool   `json:"restart"`
		AllowMissing bool   `json:"allow_missing"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	res, err := h.selectBinary(req.Name, req.Restart, req.AllowMissing)
	var se *switchError
	switch {
	case errors.Is(err, errLostPlugins):
		middleware.JSONResponse(w, http.StatusConflict, map[string]interface{}{
			"error":   fmt.Sprintf("the new Caddy binary lacks %d plugin(s) that configured features need", len(res.lost)),
			"code":    "missing_plugins",
			"missing": res.lost,
		})
		return
	case errors.As(err, &se):
		if se.output != "" {
			middleware.JSONResponse(w, se.status, map[string]string{"error": se.msg, "output": se.output})
		} else {
			middleware.ErrorResponse(w, se.status, se.msg)
		}
		return
	}
	h.auditLog(r, "caddy_binary_select", h.binarySwitchNote(req.Name, res))
	caps, _ := h.plugins.DetectCapabilities()
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"status":       "selected",
		"current":      res.path,
		"restarted":    res.restarted,
		"running":      h.supervisor.Status().Running,
		"capabilities": caps,
		"disabled":     res.lost,
	})
}

func (h *Handler) handleDeleteBinary(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p := h.plugins.BuiltBinaryPath(name)
	if p == "" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid binary name")
		return
	}
	if filepath.Clean(p) == filepath.Clean(h.supervisor.CaddyBin()) {
		middleware.ErrorResponse(w, http.StatusConflict, "this binary is in use; switch to another one first")
		return
	}
	if err := h.plugins.DeleteBuiltBinary(name); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if gs, _ := h.db.GetGlobalSettings(); gs != nil && gs.CaddyBinary == name {
		_ = h.db.SetCaddyBinary("")
	}
	h.auditLog(r, "caddy_binary_delete", "Deleted Caddy build "+name)
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handleProcessInfo(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.supervisor.ProcessInfo())
}

func (h *Handler) handleCleanBuild(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IncludeToolchain bool `json:"include_toolchain"`
	}
	_ = decodeJSON(r, &req)
	if h.buildRunning() {
		middleware.ErrorResponse(w, http.StatusConflict, plugins.ErrBuildRunning.Error())
		return
	}
	out, err := h.plugins.CleanBuildFiles(req.IncludeToolchain)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusConflict, err.Error())
		return
	}
	h.auditLog(r, "caddy_build_clean", "Cleaned Caddy build files")
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "cleaned", "output": out})
}

// handleEnsurePlugins adds (or re-enables) the plugins that configured features need,
// so the next build in the Build Center includes them.
func (h *Handler) handleEnsurePlugins(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Modules []string `json:"modules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	allowed := map[string]bool{}
	for _, m := range h.generator.MissingPlugins() {
		allowed[m.Module] = true
	}
	plugs, err := h.plugins.ListPlugins()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	added := []string{}
	for _, mod := range req.Modules {
		if !allowed[mod] {
			continue // only modules that a configured feature is missing
		}
		found := false
		for i := range plugs {
			if plugs[i].ModulePath == mod {
				found = true
				if !plugs[i].Enabled {
					plugs[i].Enabled = true
					if err := h.db.UpdatePlugin(&plugs[i]); err != nil {
						middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
						return
					}
					added = append(added, mod)
				}
			}
		}
		if !found {
			if err := h.plugins.AddPlugin(mod, ""); err != nil {
				middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
				return
			}
			added = append(added, mod)
		}
	}
	if len(added) > 0 {
		h.auditLog(r, "plugins_added", "Added to the Caddy build for configured features: "+strings.Join(added, ", "))
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"added": added})
}

// installedBinary answers an upload or download: the new binary, and whether it was put
// in use straight away (when no usable Caddy existed, e.g. during setup).
func (h *Handler) installedBinary(w http.ResponseWriter, r *http.Request, b plugins.BuiltBinary, version, how string) {
	h.auditLog(r, "caddy_binary_add", fmt.Sprintf("Added Caddy binary %s (%s, %s, SHA-256 %s)", b.Name, how, version, b.SHA256))
	activated := h.activateBuild(plugins.BuildResult{Name: b.Name, Path: b.Path})
	middleware.JSONResponse(w, http.StatusCreated, map[string]any{
		"binary": b, "version": version, "activated": activated, "running": h.supervisor.Status().Running,
	})
}

// handleUploadBinary stores an uploaded Caddy executable (POST /api/caddy/binaries/upload,
// the raw file as the body). It is checked to be Caddy for this OS and CPU first.
func (h *Handler) handleUploadBinary(w http.ResponseWriter, r *http.Request) {
	if h.buildRunning() {
		middleware.ErrorResponse(w, http.StatusConflict, plugins.ErrBuildRunning.Error())
		return
	}
	// A slow connection may need longer than the server's usual read timeout.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(time.Hour))
	body := http.MaxBytesReader(w, r.Body, plugins.MaxBinarySize+1)
	b, version, err := h.plugins.InstallBinary(body, plugins.SourceUpload)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.installedBinary(w, r, b, version, "uploaded")
}

// handleDownloadOfficialBinary downloads a standard Caddy for this OS and CPU from
// Caddy's GitHub releases (POST /api/caddy/binaries/download).
func (h *Handler) handleDownloadOfficialBinary(w http.ResponseWriter, r *http.Request) {
	if h.buildRunning() {
		middleware.ErrorResponse(w, http.StatusConflict, plugins.ErrBuildRunning.Error())
		return
	}
	b, version, err := h.plugins.DownloadOfficial(r.Context())
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	h.installedBinary(w, r, b, version, "downloaded from Caddy's GitHub releases")
}

// handleDownloadBinary sends a stored build, upload or download to the browser
// (GET /api/caddy/binaries/{name}/download).
func (h *Handler) handleDownloadBinary(w http.ResponseWriter, r *http.Request) {
	p := h.plugins.BuiltBinaryPath(r.PathValue("name"))
	if p == "" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid binary name")
		return
	}
	name := filepath.Base(p)
	f, err := os.Open(p)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "Caddy binary not found: "+name)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		middleware.ErrorResponse(w, http.StatusNotFound, "Caddy binary not found: "+name)
		return
	}
	h.auditLog(r, "caddy_binary_download", "Downloaded Caddy binary "+name)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	http.ServeContent(w, r, name, st.ModTime(), f)
}

// handleBinaryModules lists the modules of one binary (GET /api/caddy/binaries/modules?name=;
// an empty name is the config.yaml caddy_bin).
func (h *Handler) handleBinaryModules(w http.ResponseWriter, r *http.Request) {
	p, err := h.binaryPathFor(r.URL.Query().Get("name"))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, err.Error())
		return
	}
	if !executableExists(p) {
		middleware.ErrorResponse(w, http.StatusNotFound, "Caddy executable not found: "+p)
		return
	}
	mods, err := plugins.ModulesOf(p)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"path": p, "modules": mods})
}
