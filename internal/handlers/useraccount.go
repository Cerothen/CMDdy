package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/middleware"
)

// languageCode limits a saved interface language to a short code ("" = browser default).
var languageCode = regexp.MustCompile(`^([a-z]{2}(-[a-z]{2})?)?$`)

// handleSetLanguage saves the signed-in user's interface language (PUT /api/me/language).
func (h *Handler) handleSetLanguage(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	var in struct {
		Language string `json:"language"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil || !languageCode.MatchString(in.Language) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid language")
		return
	}
	if err := h.db.SetUserLanguage(sess.UserID, in.Language); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"language": in.Language})
}

// handleUserAccount shows an admin a user's preferences, two-factor sign-in and API
// tokens (GET /api/users/{id}/account).
func (h *Handler) handleUserAccount(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	u, err := h.db.GetUserByID(id)
	if err != nil || u == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "user not found")
		return
	}
	totp := false
	if t, err := h.db.GetUserTOTP(u.Username); err == nil && t != nil && t.Enabled {
		totp = true
	}
	keys, _ := h.db.ListPasskeys(u.Username)
	tokens, _ := h.db.ListAPITokens(u.Username)
	if tokens == nil {
		tokens = []database.APIToken{}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"theme":    h.db.GetUserTheme(id),
		"language": h.db.GetUserLanguage(id),
		"totp":     totp,
		"passkeys": len(keys),
		"tokens":   tokens,
	})
}

// handleSetUserPrefs lets an admin set a user's theme and language (PUT /api/users/{id}/prefs).
func (h *Handler) handleSetUserPrefs(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	u, err := h.db.GetUserByID(id)
	if err != nil || u == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "user not found")
		return
	}
	var in struct {
		Theme    *string `json:"theme"`
		Language *string `json:"language"`
	}
	if err := decodeJSON(r, &in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if in.Theme != nil {
		if !themeName.MatchString(*in.Theme) {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid theme")
			return
		}
		if err := h.db.SetUserTheme(id, *in.Theme); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if in.Language != nil {
		if !languageCode.MatchString(*in.Language) {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid language")
			return
		}
		if err := h.db.SetUserLanguage(id, *in.Language); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	h.auditLog(r, "user_prefs", "Changed theme / language of user "+u.Username)
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "saved"})
}

// handleResetUser2FA removes a user's authenticator app and passkeys, for a user who lost
// them (DELETE /api/users/{id}/2fa). They sign in with their password alone afterwards.
func (h *Handler) handleResetUser2FA(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	u, err := h.db.GetUserByID(id)
	if err != nil || u == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "user not found")
		return
	}
	if err := h.db.DeleteUserTOTP(u.Username); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.db.DeleteUserPasskeys(u.Username); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "user_2fa_reset", fmt.Sprintf("Removed two-factor sign-in and passkeys of user %s", u.Username))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "removed"})
}

// handleGetSiteList returns the Sites & Routes list options (any signed-in user).
func (h *Handler) handleGetSiteList(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.db.GetSiteListSettings())
}

// handleSaveSiteList saves them (Settings > Web UI).
func (h *Handler) handleSaveSiteList(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetSiteListSettings()
	if err := decodeJSON(r, &s); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := h.db.SaveSiteListSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "site_list_settings", "Changed what the Sites & Routes list shows")
	middleware.JSONResponse(w, http.StatusOK, s)
}
