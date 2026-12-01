package handlers

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/sso"
)

// Single sign-on for CMDdy itself (OpenID Connect and SAML 2.0).

type ssoPending struct {
	provider  string
	nonce     string
	verifier  string
	requestID string // SAML AuthnRequest ID
	browser   string // value of the cmddy_sso cookie that started it
	created   time.Time
}

var ssoStates = struct {
	sync.Mutex
	m map[string]*ssoPending
}{m: map[string]*ssoPending{}}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func putSSOState(p *ssoPending) (string, bool) {
	state := randHex(24)
	ssoStates.Lock()
	defer ssoStates.Unlock()
	for k, v := range ssoStates.m {
		if time.Since(v.created) > 10*time.Minute {
			delete(ssoStates.m, k)
		}
	}
	if len(ssoStates.m) > 5000 {
		return state, false // too many sign-ins in flight; state is not stored
	}
	p.created = time.Now()
	ssoStates.m[state] = p
	return state, true
}

func takeSSOState(state string) *ssoPending {
	ssoStates.Lock()
	defer ssoStates.Unlock()
	p := ssoStates.m[state]
	delete(ssoStates.m, state)
	if p == nil || time.Since(p.created) > 10*time.Minute {
		return nil
	}
	return p
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// ssoBase is the address the identity provider sends users back to.
func ssoBase(r *http.Request, s models.SSOSettings) string {
	if s.PublicURL != "" {
		return s.PublicURL
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *Handler) ssoProvider(r *http.Request) (models.SSOSettings, *models.SSOProvider) {
	s := h.db.GetSSOSettings()
	p := s.Provider(r.PathValue("id"))
	if p == nil || !p.Enabled {
		return s, nil
	}
	return s, p
}

// ssoPage answers the browser with a small page: a message, or a same-site hop to the UI
// (the session cookie is SameSite=Strict, so it must not arrive via a cross-site redirect).
func ssoPage(w http.ResponseWriter, status int, title, msg, next string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	refresh := ""
	if next != "" {
		refresh = `<meta http-equiv="refresh" content="0;url=` + html.EscapeString(next) + `">`
	}
	fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="utf-8">%s<title>%s</title>
<style>body{font-family:system-ui,sans-serif;background:#0f1419;color:#e6e6e6;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
div{max-width:520px;padding:24px;border:1px solid #2a3240;border-radius:8px;background:#161b22}a{color:#58a6ff}</style></head>
<body><div><h2>%s</h2><p>%s</p><p><a href="/">Back to CMDdy</a></p></div></body></html>`,
		refresh, html.EscapeString(title), html.EscapeString(title), html.EscapeString(msg))
}

func (h *Handler) ssoFail(w http.ResponseWriter, r *http.Request, p *models.SSOProvider, msg string) {
	name := "single sign-on"
	if p != nil {
		name = p.Name
	}
	_ = h.audit.LogSystem("login_failed", fmt.Sprintf("Sign-in with %s failed from %s: %s", name, r.RemoteAddr, msg))
	ssoPage(w, http.StatusForbidden, "Sign-in failed", msg, "")
}

// handleSSOProviders lists the sign-in buttons for the sign-in page (public).
func (h *Handler) handleSSOProviders(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetSSOSettings()
	out := []map[string]string{}
	for _, p := range s.Providers {
		if p.Enabled {
			out = append(out, map[string]string{"id": p.ID, "name": p.Name, "type": p.Type})
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"providers": out, "hide_password": s.HidePasswordLogin && len(out) > 0})
}

func (h *Handler) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	s, p := h.ssoProvider(r)
	if p == nil {
		ssoPage(w, http.StatusNotFound, "Sign-in unavailable", "This sign-in provider doesn't exist or is turned off.", "")
		return
	}
	if loginThrottle.blocked(r, "") > 0 {
		ssoPage(w, http.StatusTooManyRequests, "Too many sign-in attempts", "Try again in a few minutes.", "")
		return
	}
	browser := randHex(16)
	pend := &ssoPending{provider: p.ID, browser: browser}
	base := ssoBase(r, s)
	var target string
	switch p.Type {
	case "oidc":
		cfg, err := sso.Discover(p.Issuer)
		if err != nil {
			h.ssoFail(w, r, p, err.Error())
			return
		}
		pend.nonce, pend.verifier = randHex(16), randHex(32)
		state, ok := putSSOState(pend)
		if !ok {
			ssoPage(w, http.StatusServiceUnavailable, "Busy", "Too many sign-ins in progress; try again shortly.", "")
			return
		}
		target = sso.AuthCodeURL(cfg, p.ClientID, base+"/api/sso/"+p.ID+"/callback", p.Scopes, state, pend.nonce, pend.verifier)
	case "saml":
		sp, err := h.samlSP(base, p)
		if err != nil {
			h.ssoFail(w, r, p, err.Error())
			return
		}
		req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"),
			"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST")
		if err != nil {
			h.ssoFail(w, r, p, "the identity provider has no HTTP-Redirect sign-in address: "+err.Error())
			return
		}
		pend.requestID = req.ID
		state, ok := putSSOState(pend)
		if !ok {
			ssoPage(w, http.StatusServiceUnavailable, "Busy", "Too many sign-ins in progress; try again shortly.", "")
			return
		}
		u, err := req.Redirect(state, sp)
		if err != nil {
			h.ssoFail(w, r, p, err.Error())
			return
		}
		target = u.String()
	default:
		ssoPage(w, http.StatusBadRequest, "Sign-in unavailable", "Unknown provider type.", "")
		return
	}
	// Ties the reply to this browser. SAML replies arrive as a cross-site POST, which
	// only carries SameSite=None cookies (and those need HTTPS).
	ck := &http.Cookie{Name: "cmddy_sso", Value: browser, Path: "/api/sso/", HttpOnly: true, MaxAge: 600, Secure: isHTTPS(r), SameSite: http.SameSiteLaxMode}
	if p.Type == "saml" && isHTTPS(r) {
		ck.SameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, ck)
	http.Redirect(w, r, target, http.StatusFound)
}

// browserOK checks the cmddy_sso cookie. Over plain HTTP a SAML POST can't carry it, so
// there the one-time state alone ties the reply to the request.
func browserOK(r *http.Request, pend *ssoPending, samlPost bool) bool {
	c, err := r.Cookie("cmddy_sso")
	if err != nil {
		return samlPost && !isHTTPS(r)
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(pend.browser)) == 1
}

func (h *Handler) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	s, p := h.ssoProvider(r)
	if p == nil || p.Type != "oidc" {
		ssoPage(w, http.StatusNotFound, "Sign-in unavailable", "This sign-in provider doesn't exist or is turned off.", "")
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		h.ssoFail(w, r, p, "the identity provider refused: "+e+" "+q.Get("error_description"))
		return
	}
	pend := takeSSOState(q.Get("state"))
	if pend == nil || pend.provider != p.ID || !browserOK(r, pend, false) {
		h.ssoFail(w, r, p, "this sign-in link expired or was started in another browser; start again")
		return
	}
	cfg, err := sso.Discover(p.Issuer)
	if err != nil {
		h.ssoFail(w, r, p, err.Error())
		return
	}
	claims, err := sso.Exchange(cfg, p.ClientID, p.ClientSecret, ssoBase(r, s)+"/api/sso/"+p.ID+"/callback", q.Get("code"), pend.verifier, pend.nonce)
	if err != nil {
		h.ssoFail(w, r, p, err.Error())
		return
	}
	var username string
	for _, c := range append([]string{p.UsernameClaim}, "preferred_username", "email", "sub") {
		if c == "" {
			continue
		}
		if v, ok := claims[c].(string); ok && strings.TrimSpace(v) != "" {
			username = v
			break
		}
		if p.UsernameClaim != "" {
			break // a configured claim must be present
		}
	}
	gc := p.GroupsClaim
	if gc == "" {
		gc = "groups"
	}
	h.ssoFinish(w, r, p, username, claimStrings(claims[gc]))
}

func claimStrings(v interface{}) []string {
	switch x := v.(type) {
	case string:
		return strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == ' ' })
	case []interface{}:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (h *Handler) samlSP(base string, p *models.SSOProvider) (*saml.ServiceProvider, error) {
	idp, err := sso.IDPMetadata(p.IDPMetadataURL, p.IDPMetadataXML)
	if err != nil {
		return nil, err
	}
	key, cert, err := sso.SAMLKeys(filepath.Join(h.dataDir, "sso"))
	if err != nil {
		return nil, err
	}
	return sso.ServiceProvider(base, p.ID, key, cert, idp)
}

func (h *Handler) handleSSOACS(w http.ResponseWriter, r *http.Request) {
	s, p := h.ssoProvider(r)
	if p == nil || p.Type != "saml" {
		ssoPage(w, http.StatusNotFound, "Sign-in unavailable", "This sign-in provider doesn't exist or is turned off.", "")
		return
	}
	if err := r.ParseForm(); err != nil {
		h.ssoFail(w, r, p, "bad request")
		return
	}
	pend := takeSSOState(r.PostForm.Get("RelayState"))
	if pend == nil || pend.provider != p.ID || !browserOK(r, pend, true) {
		h.ssoFail(w, r, p, "this sign-in expired, was started in another browser, or was not started from CMDdy; start again from the sign-in page")
		return
	}
	sp, err := h.samlSP(ssoBase(r, s), p)
	if err != nil {
		h.ssoFail(w, r, p, err.Error())
		return
	}
	assertion, err := sp.ParseResponse(r, []string{pend.requestID})
	if err != nil {
		msg := err.Error()
		if ie, ok := err.(interface{ Unwrap() error }); ok && ie.Unwrap() != nil {
			msg += ": " + ie.Unwrap().Error()
		}
		h.ssoFail(w, r, p, "the SAML response is not valid ("+msg+")")
		return
	}
	attrs := sso.SAMLAttributes(assertion)
	uc := p.UsernameClaim
	if uc == "" {
		uc = "NameID"
	}
	username := ""
	if v := attrs[uc]; len(v) > 0 {
		username = v[0]
	}
	var groups []string
	if p.GroupsClaim != "" {
		groups = attrs[p.GroupsClaim]
	} else {
		for _, k := range []string{"groups", "Groups", "memberOf", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", "http://schemas.xmlsoap.org/claims/Group"} {
			groups = append(groups, attrs[k]...)
		}
	}
	h.ssoFinish(w, r, p, username, groups)
}

// ssoFinish maps the identity to a CMDdy user and signs it in.
func (h *Handler) ssoFinish(w http.ResponseWriter, r *http.Request, p *models.SSOProvider, username string, groups []string) {
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 128 || strings.ContainsAny(username, "\r\n\t\x00") {
		h.ssoFail(w, r, p, "the identity provider didn't send a usable username")
		return
	}
	if su := h.auth.SuperUser(); su != "" && strings.EqualFold(username, su) {
		h.ssoFail(w, r, p, "the config.yaml superuser signs in with its password only")
		return
	}
	in := map[string]bool{}
	for _, g := range groups {
		in[strings.ToLower(strings.TrimSpace(g))] = true
	}
	if allowed := strings.Fields(strings.ReplaceAll(p.AllowedGroups, ",", " ")); len(allowed) > 0 {
		ok := false
		for _, g := range allowed {
			ok = ok || in[strings.ToLower(g)]
		}
		if !ok {
			h.ssoFail(w, r, p, "your account isn't in a group that may use CMDdy")
			return
		}
	}
	mapped := ""
	for _, m := range p.RoleMappings {
		if in[strings.ToLower(m.Group)] {
			mapped = m.Role
			break
		}
	}
	u, err := h.db.GetUserByUsername(username)
	if err != nil {
		if !p.AutoCreate {
			h.ssoFail(w, r, p, fmt.Sprintf("there is no CMDdy user %q; an admin must create it (or turn on automatic accounts for %s)", username, p.Name))
			return
		}
		role := p.DefaultRole
		if mapped != "" {
			role = mapped
		}
		// The account gets a random password nobody knows: it signs in through the IdP.
		if err := h.auth.CreateUser(username, randHex(32), role); err != nil {
			h.ssoFail(w, r, p, "could not create the account: "+err.Error())
			return
		}
		if u, err = h.db.GetUserByUsername(username); err != nil {
			h.ssoFail(w, r, p, "could not create the account")
			return
		}
		_ = h.audit.Log(&u.ID, u.Username, "user_create", fmt.Sprintf("Account %s created on first sign-in with %s (role %s)", username, p.Name, role))
	} else if mapped != "" && mapped != u.Role {
		old := u.Role
		if err := h.db.SetUserRole(u.ID, mapped); err == nil {
			u.Role = mapped
			_ = h.audit.Log(&u.ID, u.Username, "user_update", fmt.Sprintf("Role of %s changed from %s to %s by the group mapping of %s", username, old, mapped, p.Name))
		}
	}
	sess, err := h.auth.NewSession(u.ID, u.Username, u.Role)
	if err != nil {
		h.ssoFail(w, r, p, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "cmddy_sso", Value: "", Path: "/api/sso/", MaxAge: -1, HttpOnly: true, Secure: isHTTPS(r)})
	http.SetCookie(w, &http.Cookie{Name: "cmddy_session", Value: sess.ID, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r), Expires: sess.ExpiresAt})
	_ = h.audit.Log(&sess.UserID, sess.Username, "login", fmt.Sprintf("User %s signed in with %s", sess.Username, p.Name))
	ssoPage(w, http.StatusOK, "Signed in", "Opening CMDdy...", "/")
}

// handleSSOMetadata serves the SAML service provider metadata for the IdP admin.
func (h *Handler) handleSSOMetadata(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetSSOSettings()
	p := s.Provider(r.PathValue("id"))
	if p == nil || p.Type != "saml" {
		http.NotFound(w, r)
		return
	}
	sp, err := h.samlSP(ssoBase(r, s), p)
	if err != nil {
		// Without IdP metadata the SP description is still useful.
		key, cert, kerr := sso.SAMLKeys(filepath.Join(h.dataDir, "sso"))
		if kerr != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, kerr.Error())
			return
		}
		sp, _ = sso.ServiceProvider(ssoBase(r, s), p.ID, key, cert, nil)
	}
	b, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(b)
}

// ---------- settings (admin) ----------

const maskedSecret = "********"

func (h *Handler) handleGetSSOSettings(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetSSOSettings()
	base := ssoBase(r, s)
	type view struct {
		models.SSOProvider
		CallbackURL string `json:"callback_url"`
		MetadataURL string `json:"metadata_url,omitempty"`
		ACSURL      string `json:"acs_url,omitempty"`
		HasSecret   bool   `json:"has_secret"`
	}
	out := []view{}
	for _, p := range s.Providers {
		v := view{SSOProvider: p, HasSecret: p.ClientSecret != ""}
		if v.ClientSecret != "" {
			v.ClientSecret = maskedSecret
		}
		if p.Type == "saml" {
			v.MetadataURL = base + "/api/sso/" + p.ID + "/metadata"
			v.ACSURL = base + "/api/sso/" + p.ID + "/acs"
		} else {
			v.CallbackURL = base + "/api/sso/" + p.ID + "/callback"
		}
		out = append(out, v)
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"public_url": s.PublicURL, "hide_password_login": s.HidePasswordLogin, "providers": out, "base": base,
	})
}

func (h *Handler) handleSaveSSOSettings(w http.ResponseWriter, r *http.Request) {
	var in models.SSOSettings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	in = in.Normalized()
	if in.PublicURL != "" && !strings.HasPrefix(in.PublicURL, "https://") && !strings.HasPrefix(in.PublicURL, "http://") {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the public URL must start with https://")
		return
	}
	old := h.db.GetSSOSettings()
	seen := map[string]bool{}
	for i := range in.Providers {
		p := &in.Providers[i]
		if !models.ValidSSOID(p.ID) {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("provider id %q: use lowercase letters, digits and dashes", p.ID))
			return
		}
		if seen[p.ID] {
			middleware.ErrorResponse(w, http.StatusBadRequest, "two providers use the id "+p.ID)
			return
		}
		seen[p.ID] = true
		switch p.Type {
		case "oidc":
			if p.Enabled && (p.Issuer == "" || p.ClientID == "") {
				middleware.ErrorResponse(w, http.StatusBadRequest, p.Name+": the issuer URL and client ID are required")
				return
			}
			if p.ClientSecret == maskedSecret {
				if op := old.Provider(p.ID); op != nil {
					p.ClientSecret = op.ClientSecret
				} else {
					p.ClientSecret = ""
				}
			}
		case "saml":
			if p.Enabled && p.IDPMetadataURL == "" && strings.TrimSpace(p.IDPMetadataXML) == "" {
				middleware.ErrorResponse(w, http.StatusBadRequest, p.Name+": the IdP metadata URL or XML is required")
				return
			}
			p.ClientSecret = ""
		default:
			middleware.ErrorResponse(w, http.StatusBadRequest, "provider type must be oidc or saml")
			return
		}
	}
	if err := h.db.SaveSSOSettings(in); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	var names []string
	for _, p := range in.Providers {
		names = append(names, fmt.Sprintf("%s (%s, enabled: %v)", p.Name, p.Type, p.Enabled))
	}
	h.auditLog(r, "sso_settings_update", "Single sign-on providers: "+strings.Join(names, "; "))
	h.handleGetSSOSettings(w, r)
}

// handleCheckSSO tests a provider's discovery document or metadata.
func (h *Handler) handleCheckSSO(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetSSOSettings()
	p := s.Provider(r.PathValue("id"))
	if p == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "save the provider first")
		return
	}
	switch p.Type {
	case "oidc":
		cfg, err := sso.Discover(p.Issuer)
		if err != nil {
			middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"ok": true, "detail": "Discovery OK. Sign-in page: " + cfg.AuthorizationEndpoint})
	case "saml":
		sp, err := h.samlSP(ssoBase(r, s), p)
		if err != nil {
			middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		loc := sp.GetSSOBindingLocation("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect")
		if loc == "" {
			middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"ok": false, "error": "the IdP metadata has no HTTP-Redirect single sign-on address"})
			return
		}
		middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"ok": true, "detail": "Metadata OK (" + sp.IDPMetadata.EntityID + "). Sign-in page: " + loc})
	}
}
