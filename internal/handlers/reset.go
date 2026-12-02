package handlers

import (
	"net/http"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/middleware"
)

// ResetRequested reports whether an admin asked to reset CMDdy to a fresh install.
func (h *Handler) ResetRequested() bool { return h.resetPending.Load() }

// POST /api/system/reset {"code": "123456"} or {"password": "..."} (admin): wipe the
// data directory and start again as a new installation. The admin confirms with their
// two-factor code when they have two-factor sign-in, otherwise with their password.
// CMDdy shuts down, main deletes the data, then CMDdy restarts.
func (h *Handler) handleFactoryReset(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	var in struct {
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if h.restart == nil {
		middleware.ErrorResponse(w, http.StatusConflict, "CMDdy can't restart itself here, so it can't be reset from the web UI")
		return
	}
	if t, err := h.db.GetUserTOTP(sess.Username); err == nil && t != nil && t.Enabled {
		if strings.TrimSpace(in.Code) == "" {
			middleware.ErrorResponse(w, http.StatusBadRequest, "enter the code from your authenticator app")
			return
		}
		if _, ok := h.checkSecondFactor(sess.Username, in.Code); !ok {
			h.auditLog(r, "reset_denied", "Reset to a fresh install refused: wrong two-factor code")
			middleware.ErrorResponse(w, http.StatusForbidden, "wrong code")
			return
		}
	} else if in.Password == "" || !h.auth.CheckPassword(sess.Username, in.Password) {
		h.auditLog(r, "reset_denied", "Reset to a fresh install refused: wrong password")
		middleware.ErrorResponse(w, http.StatusForbidden, "wrong password")
		return
	}
	if !h.resetPending.CompareAndSwap(false, true) {
		middleware.JSONResponse(w, http.StatusAccepted, map[string]string{"status": "resetting"})
		return
	}
	h.auditLog(r, "reset", "Reset to a fresh install: the data directory is wiped and CMDdy restarts")
	middleware.JSONResponse(w, http.StatusAccepted, map[string]string{"status": "resetting"})
	// Let the answer reach the browser before the server shuts down.
	go func() {
		time.Sleep(500 * time.Millisecond)
		h.restart()
	}()
}
