package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
	"github.com/Cerothen/CMDdy/internal/updater"
)

// setupUpdater creates CMDdy's own update checker (Settings > Updates).
func (h *Handler) setupUpdater() {
	exe, _ := os.Executable()
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	h.updates = &updater.Manager{
		Version:  AppVersion,
		Exe:      exe,
		Settings: h.db.GetUpdateSettings,
		OnAvailable: func(r updater.Release) {
			kind := "release"
			if r.Prerelease {
				kind = "pre-release"
			}
			msg := "CMDdy " + r.Tag + " (" + kind + ") is available; this server runs " + AppVersion + ". See Settings > Updates."
			if r.URL != "" {
				msg += " " + r.URL
			}
			_ = h.audit.LogSystem("update_available", msg)
			if h.notifier != nil {
				h.notifier.Notify(notify.Event{Kind: models.NotifyUpdate, Key: models.NotifyUpdate + ":" + r.Tag, Title: "CMDdy " + r.Tag + " is available", Message: msg})
			}
		},
		OnInstalled: func(from, to string) {
			_ = h.audit.LogSystem("update_installed", "Updated CMDdy from "+from+" to "+to+"; restarting")
		},
		Restart: func() {
			if h.restart != nil {
				h.restart()
			}
		},
	}
}

// Executable is the path of the running program (before any update replaced it).
func (h *Handler) Executable() string { return h.updates.Exe }

// SetRestart sets how CMDdy restarts itself after installing an update.
func (h *Handler) SetRestart(fn func()) { h.restart = fn }

type updatesView struct {
	updater.Status
	Settings   models.UpdateSettings `json:"settings"`
	CanRestart bool                  `json:"can_restart"`
}

func (h *Handler) updatesView() updatesView {
	return updatesView{Status: h.updates.Status(), Settings: h.db.GetUpdateSettings(), CanRestart: h.restart != nil}
}

func (h *Handler) handleGetUpdates(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.updatesView())
}

func (h *Handler) handleSaveUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var in models.UpdateSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "bad request")
		return
	}
	in = in.Normalized()
	if err := h.db.SaveUpdateSettings(in); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "update_settings", "Update check: "+in.Mode+", channel "+in.Channel)
	middleware.JSONResponse(w, http.StatusOK, h.updatesView())
}

func (h *Handler) handleCheckUpdates(w http.ResponseWriter, r *http.Request) {
	h.updates.Check(context.WithoutCancel(r.Context()))
	middleware.JSONResponse(w, http.StatusOK, h.updatesView())
}

func (h *Handler) handleInstallUpdate(w http.ResponseWriter, r *http.Request) {
	st := h.updates.Status()
	if err := h.updates.Install(); err != nil {
		middleware.ErrorResponse(w, http.StatusConflict, err.Error())
		return
	}
	if st.Latest != nil {
		h.auditLog(r, "update_install", "Installing CMDdy "+st.Latest.Tag+" (was "+AppVersion+")")
	}
	middleware.JSONResponse(w, http.StatusAccepted, h.updatesView())
}
