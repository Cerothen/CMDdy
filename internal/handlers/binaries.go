package handlers

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

// binaryPathFor maps a selection ("" = config.yaml) to an executable path.
func (h *Handler) binaryPathFor(name string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return h.yamlBin, nil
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

// CaddyAvailable reports whether the Caddy executable in use exists.
func (h *Handler) CaddyAvailable() bool {
	return executableExists(h.supervisor.CaddyBin())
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
	if executableExists(h.yamlBin) {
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
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"current":        h.supervisor.CaddyBin(),
		"yaml_bin":       h.yamlBin,
		"yaml_bin_found": executableExists(h.yamlBin),
		"target":         plugins.TargetPlatform(),
		"selected":       selected,
		"bin_dir":        h.plugins.BinDir(),
		"binaries":       h.plugins.ListBuiltBinaries(),
	})
}

// handleSelectBinary switches the Caddy executable. With restart, a running Caddy is
// stopped and started again on the new binary (after validating the current Caddyfile
// with it); if the new binary fails, the previous one is restored.
func (h *Handler) handleSelectBinary(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		Restart bool   `json:"restart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	newPath, err := h.binaryPathFor(req.Name)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}

	h.applyMu.Lock()
	defer h.applyMu.Unlock()

	oldPath := h.supervisor.CaddyBin()
	running := h.supervisor.Status().Running
	h.useBinary(newPath)

	restarted := false
	if req.Restart && running {
		content, rerr := os.ReadFile(h.generator.CaddyfilePath())
		if rerr == nil {
			if out, verr := h.supervisor.Validate(string(content)); verr != nil {
				h.useBinary(oldPath)
				middleware.JSONResponse(w, http.StatusBadRequest, map[string]string{
					"error":  "the new binary rejects the current Caddyfile: " + firstErrorLine(out, verr),
					"output": out,
				})
				return
			}
		}
		_ = h.supervisor.Stop()
		if serr := h.supervisor.Start(); serr != nil {
			h.useBinary(oldPath)
			_ = h.supervisor.Start()
			middleware.ErrorResponse(w, http.StatusInternalServerError, "could not start Caddy with the new binary, switched back: "+serr.Error())
			return
		}
		restarted = true
	}
	if err := h.db.SetCaddyBinary(strings.TrimSpace(req.Name)); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	label := req.Name
	if label == "" {
		label = "config.yaml caddy_bin (" + filepath.Base(h.yamlBin) + ")"
	}
	h.auditLog(r, "caddy_binary_select", fmt.Sprintf("Caddy binary set to %s (restarted: %v)", label, restarted))
	caps, _ := h.plugins.DetectCapabilities()
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"status":       "selected",
		"current":      newPath,
		"restarted":    restarted,
		"running":      h.supervisor.Status().Running,
		"capabilities": caps,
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
	out := h.plugins.CleanBuildFiles(req.IncludeToolchain)
	h.auditLog(r, "caddy_build_clean", "Cleaned Caddy build files")
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "cleaned", "output": out})
}

func (h *Handler) handleBuildCaddy(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Cleanup *bool `json:"cleanup"`
	}{}
	_ = decodeJSON(r, &req)
	cleanup := req.Cleanup == nil || *req.Cleanup

	plugs, err := h.plugins.ListPlugins()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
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

	h.auditLog(r, "caddy_build", fmt.Sprintf("Building custom Caddy with %d modules (cleanup: %v)", len(modules), cleanup))
	res, err := h.plugins.Build(modules, cleanup)
	if err != nil {
		middleware.JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": "Build failed: " + err.Error(), "output": res.Output})
		return
	}
	h.auditLog(r, "caddy_build_complete", "Custom Caddy built: "+res.Path)
	// With no usable Caddy before this build, start using the new one straight away.
	activated := false
	if !h.CaddyAvailable() {
		if err := h.db.SetCaddyBinary(res.Name); err == nil {
			h.useBinary(res.Path)
			activated = true
			_ = h.audit.LogSystem("caddy_binary_auto", "No Caddy binary was available; using new build "+res.Name)
			go h.AutoStart()
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"status":    "built",
		"activated": activated,
		"output":    res.Output,
		"name":      res.Name,
		"path":      res.Path,
		"running":   h.supervisor.Status().Running,
	})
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
