package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
)

// TestFactoryReset: the reset needs the admin's password, or their two-factor code
// once two-factor sign-in is on; then it flags the reset and restarts CMDdy.
func TestFactoryReset(t *testing.T) {
	h, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	expect(t, mux, ck, "POST", "/api/system/reset", `{"password":"secret123"}`, http.StatusConflict) // can't restart
	restarted := make(chan struct{}, 1)
	h.SetRestart(func() { restarted <- struct{}{} })

	expect(t, mux, ck, "POST", "/api/system/reset", `{"password":"wrong"}`, http.StatusForbidden)
	expect(t, mux, ck, "POST", "/api/system/reset", `{}`, http.StatusForbidden)

	// With two-factor on, the password alone is not enough.
	key, err := newTOTPKey("superadmin")
	if err != nil {
		t.Fatal(err)
	}
	secret := key.Secret()
	if err := h.db.SaveUserTOTP(&database.UserTOTP{Username: "superadmin", Secret: secret, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	expect(t, mux, ck, "POST", "/api/system/reset", `{"password":"secret123"}`, http.StatusBadRequest)
	expect(t, mux, ck, "POST", "/api/system/reset", `{"code":"000000x"}`, http.StatusForbidden)
	if h.ResetRequested() {
		t.Fatal("reset flagged without a valid confirmation")
	}
	code, err := totpCode(secret, time.Now().Unix()/30)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, mux, ck, "POST", "/api/system/reset", `{"code":"`+code+`"}`, http.StatusAccepted)
	if !h.ResetRequested() {
		t.Fatal("reset not flagged")
	}
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("CMDdy was not restarted")
	}
}
