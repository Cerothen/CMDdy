package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/middleware"
)

// Passkeys (WebAuthn): sign in without a password, with a phishing-resistant credential
// kept on the device or a security key. A passkey belongs to one host name (the RP ID);
// browsers don't allow passkeys on IP addresses.

type passkeyUser struct {
	name   string
	handle []byte
	creds  []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u *passkeyUser) WebAuthnName() string                       { return u.name }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type pkCeremony struct {
	data     webauthn.SessionData
	username string // registration only
	name     string
	rpID     string
	created  time.Time
}

var pkCeremonies = struct {
	sync.Mutex
	m map[string]*pkCeremony
}{m: map[string]*pkCeremony{}}

func putCeremony(c *pkCeremony) string {
	id := randHex(16)
	pkCeremonies.Lock()
	defer pkCeremonies.Unlock()
	for k, v := range pkCeremonies.m {
		if time.Since(v.created) > 5*time.Minute {
			delete(pkCeremonies.m, k)
		}
	}
	if len(pkCeremonies.m) > 2000 {
		return ""
	}
	c.created = time.Now()
	pkCeremonies.m[id] = c
	return id
}

func takeCeremony(id string) *pkCeremony {
	pkCeremonies.Lock()
	defer pkCeremonies.Unlock()
	c := pkCeremonies.m[id]
	delete(pkCeremonies.m, id)
	if c == nil || time.Since(c.created) > 5*time.Minute {
		return nil
	}
	return c
}

// relyingParty describes this site for WebAuthn, from the address the browser uses.
func (h *Handler) relyingParty(r *http.Request) (*webauthn.WebAuthn, string, error) {
	host := r.Host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		host = hh
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if net.ParseIP(host) != nil {
		return nil, "", errors.New("passkeys need CMDdy to be opened by a host name (for example https://cmddy.lan:8443), not an IP address")
	}
	if !isHTTPS(r) && host != "localhost" {
		return nil, "", errors.New("passkeys need CMDdy to be opened over HTTPS")
	}
	scheme := "https"
	if !isHTTPS(r) {
		scheme = "http"
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: "CMDdy",
		RPOrigins:     []string{scheme + "://" + r.Host},
	})
	return w, host, err
}

func (h *Handler) loadPasskeyUser(username string) (*passkeyUser, []database.Passkey, error) {
	handle, err := h.db.PasskeyHandle(username)
	if err != nil {
		return nil, nil, err
	}
	list, err := h.db.ListPasskeys(username)
	if err != nil {
		return nil, nil, err
	}
	u := &passkeyUser{name: username, handle: handle}
	for _, p := range list {
		var c webauthn.Credential
		if json.Unmarshal([]byte(p.Credential), &c) == nil {
			u.creds = append(u.creds, c)
		}
	}
	return u, list, nil
}

func (h *Handler) handleListPasskeys(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	list, err := h.db.ListPasskeys(sess.Username)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, rpID, rpErr := h.relyingParty(r)
	resp := map[string]interface{}{"passkeys": list, "rp_id": rpID}
	if rpErr != nil {
		resp["unavailable"] = rpErr.Error()
	}
	middleware.JSONResponse(w, http.StatusOK, resp)
}

func (h *Handler) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	var req struct {
		Name string `json:"name"`
	}
	_ = decodeJSON(r, &req)
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = "Passkey"
	}
	if len(req.Name) > 60 || strings.ContainsAny(req.Name, "\r\n") {
		middleware.ErrorResponse(w, http.StatusBadRequest, "name too long")
		return
	}
	wa, rpID, err := h.relyingParty(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	u, _, err := h.loadPasskeyUser(sess.Username)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	var exclude []protocol.CredentialDescriptor
	for _, c := range u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, data, err := wa.BeginRegistration(u,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(exclude))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := putCeremony(&pkCeremony{data: *data, username: sess.Username, name: req.Name, rpID: rpID})
	if id == "" {
		middleware.ErrorResponse(w, http.StatusServiceUnavailable, "too many passkey requests in progress")
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"ceremony": id, "options": opts})
}

func (h *Handler) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	c := takeCeremony(r.URL.Query().Get("ceremony"))
	if c == nil || c.username != sess.Username {
		middleware.ErrorResponse(w, http.StatusBadRequest, "this request expired; try again")
		return
	}
	wa, rpID, err := h.relyingParty(r)
	if err != nil || rpID != c.rpID {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the address changed during registration; try again")
		return
	}
	u, _, err := h.loadPasskeyUser(sess.Username)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	cred, err := wa.FinishRegistration(u, c.data, r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the passkey could not be registered: "+protocolErr(err))
		return
	}
	b, _ := json.Marshal(cred)
	pk := &database.Passkey{Username: sess.Username, Name: c.name, RPID: rpID, CredID: cred.ID, Credential: string(b)}
	if err := h.db.AddPasskey(pk); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "passkey_added", fmt.Sprintf("Passkey %q added for %s (host %s)", c.name, sess.Username, rpID))
	middleware.JSONResponse(w, http.StatusOK, pk)
}

func protocolErr(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) && pe.DevInfo != "" {
		return pe.Details + " (" + pe.DevInfo + ")"
	}
	return err.Error()
}

func (h *Handler) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	ok, err := h.db.DeletePasskey(id, sess.Username)
	if err != nil || !ok {
		middleware.ErrorResponse(w, http.StatusNotFound, "passkey not found")
		return
	}
	h.auditLog(r, "passkey_removed", fmt.Sprintf("Passkey #%d of %s removed", id, sess.Username))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ---------- sign-in (public) ----------

func (h *Handler) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if middleware.CrossSite(r) {
		middleware.ErrorResponse(w, http.StatusForbidden, "request from another site refused")
		return
	}
	wa, rpID, err := h.relyingParty(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	opts, data, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := putCeremony(&pkCeremony{data: *data, rpID: rpID})
	if id == "" {
		middleware.ErrorResponse(w, http.StatusServiceUnavailable, "too many sign-ins in progress")
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"ceremony": id, "options": opts})
}

func (h *Handler) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if middleware.CrossSite(r) {
		middleware.ErrorResponse(w, http.StatusForbidden, "request from another site refused")
		return
	}
	if wait := loginThrottle.blocked(r, ""); wait > 0 {
		middleware.ErrorResponse(w, http.StatusTooManyRequests, fmt.Sprintf("too many failed sign-ins; try again in %s", wait.Round(time.Second)))
		return
	}
	c := takeCeremony(r.URL.Query().Get("ceremony"))
	wa, rpID, err := h.relyingParty(r)
	if c == nil || err != nil || rpID != c.rpID {
		middleware.ErrorResponse(w, http.StatusBadRequest, "this sign-in expired; try again")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request")
		return
	}
	var found *passkeyUser
	var rows []database.Passkey
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		name, err := h.db.PasskeyUser(userHandle)
		if err != nil {
			return nil, errors.New("unknown passkey")
		}
		u, list, err := h.loadPasskeyUser(name)
		if err != nil {
			return nil, err
		}
		found, rows = u, list
		return u, nil
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	cred, err := wa.FinishDiscoverableLogin(handler, c.data, r)
	if err != nil || found == nil {
		loginThrottle.fail(r, "")
		_ = h.audit.LogSystem("login_failed", fmt.Sprintf("Passkey sign-in failed from %s: %s", r.RemoteAddr, protocolErr(errOr(err, "unknown user"))))
		middleware.ErrorResponse(w, http.StatusUnauthorized, "this passkey isn't registered with CMDdy (or was removed)")
		return
	}
	if cred.Authenticator.CloneWarning {
		_ = h.audit.LogSystem("passkey_clone_warning", "Passkey of "+found.name+" reported a sign counter that went backwards (possible cloned authenticator)")
	}
	for _, p := range rows {
		if bytes.Equal(p.CredID, cred.ID) {
			b, _ := json.Marshal(cred)
			_ = h.db.UpdatePasskeyCredential(p.ID, string(b))
		}
	}
	var userID int64
	role := "admin"
	if su := h.auth.SuperUser(); su == "" || found.name != su {
		u, err := h.db.GetUserByUsername(found.name)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusUnauthorized, "the account of this passkey no longer exists")
			return
		}
		userID, role = u.ID, u.Role
	}
	sess, err := h.auth.NewSession(userID, found.name, role)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "cmddy_session", Value: sess.ID, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r), Expires: sess.ExpiresAt})
	_ = h.audit.Log(&sess.UserID, sess.Username, "login", fmt.Sprintf("User %s signed in with a passkey", sess.Username))
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"user": h.meInfo(sess)})
}

func errOr(err error, msg string) error {
	if err != nil {
		return err
	}
	return errors.New(msg)
}
