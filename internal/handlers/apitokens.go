package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// routeRecorder registers routes and remembers them for the OpenAPI description.
type routeRecorder struct {
	mux       *http.ServeMux
	h         *Handler
	nextAdmin bool
}

type apiRoute struct {
	Method, Path string
	Admin        bool
	Public       bool
}

func (rr *routeRecorder) add(pattern string, public bool) {
	method, path, ok := strings.Cut(pattern, " ")
	if ok && strings.HasPrefix(path, "/api/") {
		rr.h.routes = append(rr.h.routes, apiRoute{Method: method, Path: path, Admin: rr.nextAdmin, Public: public})
	}
	rr.nextAdmin = false
}

func (rr *routeRecorder) Handle(pattern string, hd http.Handler) {
	rr.add(pattern, false)
	rr.mux.Handle(pattern, hd)
}

func (rr *routeRecorder) HandleFunc(pattern string, f http.HandlerFunc) {
	rr.add(pattern, true)
	rr.mux.HandleFunc(pattern, f)
}

type tokenView struct {
	database.APIToken
	Expired bool `json:"expired"`
}

func (h *Handler) handleListTokens(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	owner := sess.Username
	if r.URL.Query().Get("all") == "1" && sess.Role == "admin" {
		owner = ""
	}
	ts, err := h.db.ListAPITokens(owner)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]tokenView, 0, len(ts))
	for _, t := range ts {
		out = append(out, tokenView{APIToken: t, Expired: t.ExpiresAt != nil && time.Now().After(*t.ExpiresAt)})
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"tokens": out, "features": models.Features, "labels": featureLabels,
		"effective": h.auth.Effective(sess).Features, "is_admin": sess.Role == "admin",
	})
}

func (h *Handler) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	var req struct {
		Name        string            `json:"name"`
		Scopes      map[string]string `json:"scopes"`
		Admin       bool              `json:"admin"`
		ExpiresDays int               `json:"expires_days"` // 0 = never
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 80 || strings.ContainsAny(req.Name, "\r\n") {
		middleware.ErrorResponse(w, http.StatusBadRequest, "give the token a name (up to 80 characters)")
		return
	}
	if req.ExpiresDays < 0 || req.ExpiresDays > 3650 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "expiry must be between 0 (never) and 3650 days")
		return
	}
	if req.Admin && sess.Role != "admin" {
		middleware.ErrorResponse(w, http.StatusForbidden, "only admins can give a token the admin scope")
		return
	}
	// A token never gets more than its owner has.
	eff := h.auth.Effective(sess).Features
	scopes := map[string]string{}
	for f, lv := range req.Scopes {
		if lv != "view" && lv != "edit" {
			continue
		}
		if !models.LevelAtLeast(eff[f], lv) {
			middleware.ErrorResponse(w, http.StatusForbidden, fmt.Sprintf("you don't have %s access to %s yourself", lv, featureLabels[f]))
			return
		}
		scopes[f] = lv
	}
	if len(scopes) == 0 && !req.Admin {
		middleware.ErrorResponse(w, http.StatusBadRequest, "choose at least one scope")
		return
	}
	var exp *time.Time
	if req.ExpiresDays > 0 {
		t := time.Now().Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
		exp = &t
	}
	secret, t, err := h.auth.NewAPIToken(sess.Username, req.Name, scopes, req.Admin, exp)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "api_token_created", fmt.Sprintf("API token %q (%s) created, scopes %s%s", t.Name, t.Prefix, scopeText(scopes), map[bool]string{true: " + admin", false: ""}[req.Admin]))
	middleware.JSONResponse(w, http.StatusCreated, map[string]interface{}{"token": secret, "info": t})
}

func scopeText(s map[string]string) string {
	var parts []string
	for _, f := range models.Features {
		if lv, ok := s[f]; ok {
			parts = append(parts, f+":"+lv)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func (h *Handler) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	owner := sess.Username
	if sess.Role == "admin" {
		owner = ""
	}
	ok, err := h.db.DeleteAPIToken(id, owner)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		middleware.ErrorResponse(w, http.StatusNotFound, "token not found")
		return
	}
	h.auditLog(r, "api_token_revoked", fmt.Sprintf("API token #%d revoked", id))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "revoked"})
}
