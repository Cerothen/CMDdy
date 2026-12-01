package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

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

// POST /api/updates/install installs the newer release found by the last check, or the
// release named by {"tag": ...} (which may be older: a downgrade the UI warns about).
func (h *Handler) handleInstallUpdate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Tag string `json:"tag"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil && err != io.EOF {
			middleware.ErrorResponse(w, http.StatusBadRequest, "bad request")
			return
		}
	}
	tag := strings.TrimSpace(in.Tag)
	if tag == "" {
		st := h.updates.Status()
		if err := h.updates.Install(); err != nil {
			middleware.ErrorResponse(w, http.StatusConflict, err.Error())
			return
		}
		if st.Latest != nil {
			tag = st.Latest.Tag
		}
	} else {
		if !updater.Valid(tag) {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid release tag")
			return
		}
		if err := h.updates.InstallTag(context.WithoutCancel(r.Context()), tag); err != nil {
			middleware.ErrorResponse(w, http.StatusConflict, err.Error())
			return
		}
	}
	what := "Installing CMDdy " + tag + " (was " + AppVersion + ")"
	if updater.Valid(AppVersion) && updater.Compare(tag, AppVersion) < 0 {
		what = "Downgrading CMDdy to " + tag + " (was " + AppVersion + ")"
	}
	h.auditLog(r, "update_install", what)
	middleware.JSONResponse(w, http.StatusAccepted, h.updatesView())
}

// releaseView is one release in the Updates tab's release list.
type releaseView struct {
	updater.Release
	Installed bool `json:"installed"` // the running version
	Older     bool `json:"older"`     // installing it is a downgrade
}

// GET /api/updates/releases lists the 8 most recent releases and pre-releases.
func (h *Handler) handleListReleases(w http.ResponseWriter, r *http.Request) {
	rels, err := h.updates.Releases(r.Context())
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, "reading the releases from GitHub: "+err.Error())
		return
	}
	if len(rels) > 8 {
		rels = rels[:8]
	}
	valid := updater.Valid(AppVersion)
	out := make([]releaseView, 0, len(rels))
	for _, rel := range rels {
		v := releaseView{Release: rel}
		if valid {
			c := updater.Compare(rel.Tag, AppVersion)
			v.Installed, v.Older = c == 0, c < 0
		}
		out = append(out, v)
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"current": AppVersion, "releases": out, "install": h.updates.Status().Install})
}
