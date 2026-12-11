package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/middleware"
)

// Dashboard configuration of the signed-in user (GET, PUT, DELETE /api/me/dashboard):
// widget layout, widget settings and the auto-refresh interval, kept in the database.

var dashName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

// dashRefreshChoices are the Auto-Refresh values the UI offers (0 = off).
var dashRefreshChoices = []int{0, 2000, 5000, 10000, 30000}

func inRange(v *int, lo, hi int) bool { return v == nil || (*v >= lo && *v <= hi) }

func validDashboard(d *database.Dashboard) bool {
	if d.RefreshMs != nil && !slices.Contains(dashRefreshChoices, *d.RefreshMs) {
		return false
	}
	if len(d.Widgets) > 200 || len(d.Settings) > 200 {
		return false
	}
	seen := map[string]bool{}
	for _, w := range d.Widgets {
		if !dashName.MatchString(w.ID) || seen[w.ID] || w.W < 1 || w.W > 12 || !inRange(w.X, 0, 11) || !inRange(w.Y, 0, 100000) || !inRange(w.H, 1, 400) {
			return false
		}
		seen[w.ID] = true
	}
	for w, kv := range d.Settings {
		if !dashName.MatchString(w) || len(kv) > 20 {
			return false
		}
		for k, v := range kv {
			if !dashName.MatchString(k) || len(v) > 200 {
				return false
			}
		}
	}
	return true
}

func (h *Handler) handleDashboardPrefs(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var d database.Dashboard
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&d); err != nil || !validDashboard(&d) {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid dashboard configuration")
			return
		}
		if err := h.db.SaveDashboard(sess.UserID, &d); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
	case http.MethodDelete:
		if err := h.db.ResetDashboard(sess.UserID); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	d, err := h.db.GetDashboard(sess.UserID)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, d)
}
