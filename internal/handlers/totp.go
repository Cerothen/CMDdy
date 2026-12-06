package handlers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP uses HMAC-SHA1, which authenticator apps expect
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/middleware"
	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
)

// Two-factor sign-in with an authenticator app (RFC 6238: 30-second steps, 6 digits).

const totpPeriod = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return b32.EncodeToString(b)
}

func totpCode(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000), nil
}

// totpMatch checks code against the steps around now (one step of clock drift either
// way) and returns the matching step. Steps at or before notAfter are refused (reuse).
func totpMatch(secret, code string, now time.Time, notAfter int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for _, st := range []int64{cur, cur - 1, cur + 1} {
		if st <= notAfter {
			continue
		}
		want, err := totpCode(secret, st)
		if err == nil && hmac.Equal([]byte(want), []byte(code)) {
			return st, true
		}
	}
	return 0, false
}

// checkSecondFactor verifies a sign-in code (authenticator or recovery code) for user.
// It returns ok=true when the user has no two-factor sign-in.
func (h *Handler) checkSecondFactor(username, code string) (required, ok bool) {
	t, err := h.db.GetUserTOTP(username)
	if err != nil || t == nil || !t.Enabled {
		return false, true
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return true, false
	}
	if st, good := totpMatch(t.Secret, code, time.Now(), t.LastStep); good {
		t.LastStep = st
		_ = h.db.SaveUserTOTP(t)
		return true, true
	}
	// Recovery codes: single use.
	norm := strings.ToLower(strings.ReplaceAll(code, "-", ""))
	for i, hash := range t.Recovery {
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(norm)) == nil {
			t.Recovery = append(t.Recovery[:i], t.Recovery[i+1:]...)
			_ = h.db.SaveUserTOTP(t)
			_ = h.audit.LogSystem("2fa_recovery_used", fmt.Sprintf("Recovery code used by %s (%d left)", username, len(t.Recovery)))
			return true, true
		}
	}
	return true, false
}

func newRecoveryCodes() (plain, hashes []string) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	for i := 0; i < 8; i++ {
		b := make([]byte, 10)
		_, _ = rand.Read(b)
		var sb strings.Builder
		for j, c := range b {
			if j == 5 {
				sb.WriteByte('-')
			}
			sb.WriteByte(alphabet[int(c)%len(alphabet)])
		}
		code := sb.String()
		hash, _ := bcrypt.GenerateFromPassword([]byte(strings.ReplaceAll(code, "-", "")), bcrypt.DefaultCost)
		plain = append(plain, code)
		hashes = append(hashes, string(hash))
	}
	return plain, hashes
}

// GET /api/me/2fa
func (h *Handler) handleGet2FA(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	t, _ := h.db.GetUserTOTP(sess.Username)
	out := map[string]any{"enabled": t != nil && t.Enabled, "recovery_left": 0}
	if t != nil && t.Enabled {
		out["recovery_left"] = len(t.Recovery)
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

// POST /api/me/2fa/setup: makes a new (unconfirmed) secret and returns it with a QR code.
func (h *Handler) handleSetup2FA(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if t, _ := h.db.GetUserTOTP(sess.Username); t != nil && t.Enabled {
		middleware.ErrorResponse(w, http.StatusConflict, "two-factor sign-in is already on; turn it off first to set it up again")
		return
	}
	secret := newTOTPSecret()
	if err := h.db.SaveUserTOTP(&database.UserTOTP{Username: sess.Username, Secret: secret}); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	label := url.PathEscape("CMDdy:" + sess.Username)
	uri := fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&period=%d&digits=6&algorithm=SHA1", label, secret, url.QueryEscape("CMDdy"), totpPeriod)
	png, err := qrcode.Encode(uri, qrcode.Medium, 240)
	qr := ""
	if err == nil {
		qr = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"secret": secret, "uri": uri, "qr": qr})
}

// POST /api/me/2fa/enable {"code": "123456"}: confirms setup, returns recovery codes once.
func (h *Handler) handleEnable2FA(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	var in struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "bad request")
		return
	}
	t, _ := h.db.GetUserTOTP(sess.Username)
	if t == nil || t.Enabled {
		middleware.ErrorResponse(w, http.StatusBadRequest, "start the setup first")
		return
	}
	st, ok := totpMatch(t.Secret, in.Code, time.Now(), 0)
	if !ok {
		middleware.ErrorResponse(w, http.StatusBadRequest, "that code doesn't match; check the time on your phone and try the newest code")
		return
	}
	plain, hashes := newRecoveryCodes()
	t.Enabled, t.LastStep, t.Recovery = true, st, hashes
	if err := h.db.SaveUserTOTP(t); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "2fa_enabled", "Two-factor sign-in turned on for "+sess.Username)
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"enabled": true, "recovery_codes": plain})
}

// POST /api/me/2fa/disable {"code": "..."}: needs a current code (or a recovery code).
func (h *Handler) handleDisable2FA(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	var in struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "bad request")
		return
	}
	if req, ok := h.checkSecondFactor(sess.Username, in.Code); req && !ok {
		middleware.ErrorResponse(w, http.StatusBadRequest, "that code doesn't match")
		return
	}
	_ = h.db.DeleteUserTOTP(sess.Username)
	h.auditLog(r, "2fa_disabled", "Two-factor sign-in turned off for "+sess.Username)
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"enabled": false})
}

// DELETE /api/users/2fa?username=x (admin): removes the authenticator device of any user,
// the admin's own included (no code needed: an admin can manage every account anyway).
func (h *Handler) handleReset2FA(w http.ResponseWriter, r *http.Request) {
	u := strings.TrimSpace(r.URL.Query().Get("username"))
	if u == "" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "username is required")
		return
	}
	if t, err := h.db.GetUserTOTP(u); err == nil && t == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "that user has no two-factor device")
		return
	}
	if err := h.db.DeleteUserTOTP(u); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	who := "Two-factor device removed for " + u
	if s := h.session(r); s != nil && strings.EqualFold(s.Username, u) {
		who = "Two-factor device removed by " + u + " for their own account (admin, no code)"
	}
	h.auditLog(r, "2fa_reset", who)
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /api/users/2fa (admin): usernames with two-factor sign-in on.
func (h *Handler) handleList2FA(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.db.TOTPUsers())
}
