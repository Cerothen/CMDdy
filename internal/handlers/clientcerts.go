package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/clientca"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Client certificates: CMDdy's own CA issues certificates that hosts can require.
// Managing the CA and certificates is admin-only; users see their own certificates.
// While the feature is off, the CA files are removed and nothing reaches the Caddyfile.

var clientCAMu sync.Mutex

// syncClientCAFiles writes the active CA certificate and a freshly signed revocation list
// for Caddy, or removes the folder when the feature is off or there is no CA.
func (h *Handler) syncClientCAFiles() error {
	clientCAMu.Lock()
	defer clientCAMu.Unlock()
	dir := h.generator.ClientCADir()
	s, err := h.db.GetClientCertSettings()
	if err != nil {
		return err
	}
	ca, keyPEM, err := h.db.ActiveClientCA()
	if err != nil {
		return err
	}
	if !s.Enabled || ca == nil {
		if err := os.RemoveAll(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	loaded, err := clientca.Load(ca.CertPEM, keyPEM)
	if err != nil {
		return err
	}
	serials, times, err := h.db.RevokedClientSerials(ca.ID)
	if err != nil {
		return err
	}
	revoked := make([]clientca.Revoked, len(serials))
	for i := range serials {
		revoked[i] = clientca.Revoked{Serial: serials[i], At: times[i]}
	}
	n, err := h.db.NextCRLNumber(ca.ID)
	if err != nil {
		return err
	}
	crl, err := loaded.CRL(revoked, n, time.Now())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(h.generator.ClientCRLWorkDir(), 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, caddyfile.ClientCAFile), []byte(ca.CertPEM)); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, caddyfile.ClientCRLFile), []byte(crl))
}

// writeFileAtomic replaces a file in one step, so Caddy never reads half of it.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// clientCertsChanged re-signs the revocation list and marks the hosts that allow only
// some clients as changed (users, groups or certificates changed).
func (h *Handler) clientCertsChanged() {
	if err := h.syncClientCAFiles(); err != nil {
		log.Printf("client certificates: %v", err)
	}
	_ = h.db.MarkClientAuthHostsPending()
}

// runClientCRL signs a new revocation list daily, well before the last one expires.
func (h *Handler) runClientCRL(stop <-chan struct{}) {
	if err := h.syncClientCAFiles(); err != nil {
		log.Printf("client certificates: %v", err)
	}
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if err := h.syncClientCAFiles(); err != nil {
				log.Printf("client certificates: %v", err)
			}
		}
	}
}

func (h *Handler) clientRevocationPlugin() bool {
	caps, err := h.plugins.DetectCapabilities()
	return err == nil && caps.ClientRevocation
}

// handleClientCertSettings: GET and PUT /api/client-certs/settings.
func (h *Handler) handleClientCertSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var s models.ClientCertSettings
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&s); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid settings")
			return
		}
		old, _ := h.db.GetClientCertSettings()
		if s.Enabled && !old.Enabled && !h.clientRevocationPlugin() {
			middleware.ErrorResponse(w, http.StatusBadRequest, "this Caddy build lacks the revocation plugin ("+caddyfile.PluginModules["client_revocation"]+"); add it in the Build Center first")
			return
		}
		if err := h.db.SaveClientCertSettings(s); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := h.syncClientCAFiles(); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.auditLog(r, "client_certs_settings", fmt.Sprintf("Client certificates enabled=%v, default lifetime %d days", s.Enabled, s.Normalized().Days))
	}
	s, err := h.db.GetClientCertSettings()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	ca, _, err := h.db.ActiveClientCA()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{
		"settings": s, "ca": ca, "plugin": h.clientRevocationPlugin(), "plugin_module": caddyfile.PluginModules["client_revocation"],
	})
}

// handleCreateClientCA: POST /api/client-certs/ca creates (or replaces) the CA.
func (h *Handler) handleCreateClientCA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := singleLine("CA name", req.Name); err != nil || len(req.Name) > 64 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid CA name")
		return
	}
	signed, err := clientca.NewCA(req.Name, time.Now())
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "CMDdy Client CA"
	}
	ca := &models.ClientCA{Name: name, CertPEM: signed.CertPEM, Fingerprint: signed.Fingerprint, NotBefore: signed.NotBefore, NotAfter: signed.NotAfter}
	replaced, _, _ := h.db.ActiveClientCA()
	if _, err := h.db.CreateClientCA(ca, signed.KeyPEM); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.clientCertsChanged()
	if replaced != nil {
		h.auditLog(r, "client_ca_replace", fmt.Sprintf("Replaced client CA %s with %s; certificates of the old CA are no longer trusted", replaced.Name, name))
	} else {
		h.auditLog(r, "client_ca_create", "Created client CA "+name)
	}
	ca, _, _ = h.db.ActiveClientCA()
	middleware.JSONResponse(w, http.StatusOK, ca)
}

// handleClientCAPEM: GET /api/client-certs/ca.pem downloads the CA certificate.
func (h *Handler) handleClientCAPEM(w http.ResponseWriter, r *http.Request) {
	ca, _, err := h.db.ActiveClientCA()
	if err != nil || ca == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "there is no client CA")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="cmddy-client-ca.pem"`)
	_, _ = w.Write([]byte(ca.CertPEM))
}

// clientCertList returns the certificates without their PEM, with the config.yaml
// admin's name filled in.
func (h *Handler) clientCertList() ([]models.ClientCert, error) {
	list, err := h.db.ListClientCerts()
	if err != nil {
		return nil, err
	}
	super := ""
	if users, err := h.auth.ListUsers(); err == nil {
		for _, u := range users {
			if u.IsSuper {
				super = u.Username
			}
		}
	}
	for i := range list {
		list[i].CertPEM = ""
		if list[i].ConfigAdmin {
			list[i].Username = super
		}
	}
	return list, nil
}

// handleListClientCerts: GET /api/client-certs.
func (h *Handler) handleListClientCerts(w http.ResponseWriter, r *http.Request) {
	list, err := h.clientCertList()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, list)
}

// handleMyClientCerts: GET /api/me/client-certs lists the signed-in user's certificates.
func (h *Handler) handleMyClientCerts(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	list, err := h.clientCertList()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	mine := []models.ClientCert{}
	for _, c := range list {
		if c.OwnerID() == sess.UserID {
			mine = append(mine, c)
		}
	}
	middleware.JSONResponse(w, http.StatusOK, mine)
}

// randomPassword makes a PKCS#12 password when none was given.
func randomPassword() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// handleIssueClientCert: POST /api/client-certs issues a certificate, from a new key
// (returned once, as PKCS#12 and PEM) or from a CSR.
func (h *Handler) handleIssueClientCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CommonName string `json:"common_name"`
		UserID     *int64 `json:"user_id"` // nil: not linked; 0: the config.yaml admin
		Days       int    `json:"days"`
		CSR        string `json:"csr"`
		Password   string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request")
		return
	}
	s, _ := h.db.GetClientCertSettings()
	if !s.Enabled {
		middleware.ErrorResponse(w, http.StatusBadRequest, "client certificates are turned off")
		return
	}
	ca, keyPEM, err := h.db.ActiveClientCA()
	if err != nil || ca == nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "create the client CA first")
		return
	}
	if req.Days == 0 {
		req.Days = s.Days
	}
	if req.Days < 1 || req.Days > 3650 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the lifetime must be 1 to 3650 days")
		return
	}
	req.CommonName = strings.TrimSpace(req.CommonName)
	if len(req.CommonName) > 64 || singleLine("common name", req.CommonName) != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid common name")
		return
	}
	cert := models.ClientCert{CAID: ca.ID}
	uri := ""
	if req.UserID != nil {
		users, err := h.auth.ListUsers()
		if err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		var owner *models.User
		for i := range users {
			if users[i].ID == *req.UserID {
				owner = &users[i]
			}
		}
		if owner == nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, "user not found")
			return
		}
		if owner.IsSuper {
			cert.ConfigAdmin = true
		} else {
			cert.UserID = &owner.ID
		}
		uri = models.ClientUserURI(owner.ID)
		if req.CommonName == "" {
			req.CommonName = owner.Username
		}
	}
	loaded, err := clientca.Load(ca.CertPEM, keyPEM)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	signed, err := loaded.Issue(clientca.Request{CommonName: req.CommonName, UserURI: uri, Days: req.Days, CSRPEM: req.CSR}, time.Now())
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	cert.Serial = signed.Serial.String()
	cert.Fingerprint = signed.Fingerprint
	cert.CertPEM = signed.CertPEM
	cert.NotBefore, cert.NotAfter = signed.NotBefore, signed.NotAfter
	cert.CommonName = req.CommonName
	if cert.CommonName == "" {
		if csr, err := clientca.ParseCSR(req.CSR); err == nil {
			cert.CommonName = csr.Subject.CommonName
		}
	}
	if sess := h.session(r); sess != nil {
		cert.CreatedBy = sess.Username
	}
	id, err := h.db.CreateClientCert(&cert)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	saved, _ := h.db.GetClientCert(id)
	resp := map[string]any{"cert": saved, "cert_pem": signed.CertPEM}
	if signed.KeyPEM != "" {
		pw := req.Password
		if pw == "" {
			pw = randomPassword()
		}
		p12, err := clientca.PKCS12(signed.CertPEM, signed.KeyPEM, ca.CertPEM, pw)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		resp["key_pem"] = signed.KeyPEM
		resp["p12_base64"] = base64.StdEncoding.EncodeToString(p12)
		resp["p12_password"] = pw
	}
	h.auditLog(r, "client_cert_issue", fmt.Sprintf("Issued client certificate %s (serial %s, %d days)", cert.CommonName, cert.Serial, req.Days))
	middleware.JSONResponse(w, http.StatusCreated, resp)
}

// handleClientCertPEM: GET /api/client-certs/{id}/pem downloads a certificate (its owner
// may download their own).
func (h *Handler) handleClientCertPEM(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	c, err := h.db.GetClientCert(id)
	sess := h.session(r)
	if err != nil || c == nil || sess == nil || (sess.Role != "admin" && c.OwnerID() != sess.UserID) {
		middleware.ErrorResponse(w, http.StatusNotFound, "certificate not found")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="client-cert-%d.pem"`, c.ID))
	_, _ = w.Write([]byte(c.CertPEM))
}

func (h *Handler) revokeClientCerts(r *http.Request, ids []int64, reason string) (int, error) {
	n := 0
	for _, id := range ids {
		ok, err := h.db.RevokeClientCert(id, reason)
		if err != nil {
			return n, err
		}
		if ok {
			n++
			h.auditLog(r, "client_cert_revoke", fmt.Sprintf("Revoked client certificate %d (%s)", id, reason))
		}
	}
	if n > 0 {
		if err := h.syncClientCAFiles(); err != nil {
			return n, err
		}
	}
	return n, nil
}

func revokeReason(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	if s == "" {
		s = "revoked"
	}
	return s
}

// handleRevokeClientCert: POST /api/client-certs/{id}/revoke.
func (h *Handler) handleRevokeClientCert(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req)
	n, err := h.revokeClientCerts(r, []int64{id}, revokeReason(req.Reason))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n == 0 {
		middleware.ErrorResponse(w, http.StatusNotFound, "certificate not found or already revoked")
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// handleDeleteClientCert: DELETE /api/client-certs/{id} (expired, or of a replaced CA).
func (h *Handler) handleDeleteClientCert(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	ok, err := h.db.DeleteClientCert(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		middleware.ErrorResponse(w, http.StatusBadRequest, "only expired certificates, or those of a replaced CA, can be deleted (revoke the others)")
		return
	}
	h.auditLog(r, "client_cert_delete", fmt.Sprintf("Deleted client certificate %d", id))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleBulkClientCerts: POST /api/client-certs/bulk {action: revoke|delete, ids}.
func (h *Handler) handleBulkClientCerts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string  `json:"action"`
		IDs    []int64 `json:"ids"`
		Reason string  `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || len(req.IDs) == 0 || len(req.IDs) > 1000 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request")
		return
	}
	n := 0
	switch req.Action {
	case "revoke":
		var err error
		if n, err = h.revokeClientCerts(r, req.IDs, revokeReason(req.Reason)); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
	case "delete":
		for _, id := range req.IDs {
			if ok, err := h.db.DeleteClientCert(id); err == nil && ok {
				n++
				h.auditLog(r, "client_cert_delete", fmt.Sprintf("Deleted client certificate %d", id))
			}
		}
	default:
		middleware.ErrorResponse(w, http.StatusBadRequest, "unknown action")
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]int{"done": n, "skipped": len(req.IDs) - n})
}

// handleClientAuthOptions: GET /api/hosts/client-cert-options lists what a host's
// Allowed Clients picker offers.
func (h *Handler) handleClientAuthOptions(w http.ResponseWriter, r *http.Request) {
	type opt struct {
		ID    int64  `json:"id"`
		Label string `json:"label"`
		Sub   string `json:"sub"`
	}
	s, _ := h.db.GetClientCertSettings()
	resp := map[string]any{"enabled": s.Enabled, "plugin": h.clientRevocationPlugin(), "users": []opt{}, "groups": []opt{}, "certs": []opt{}}
	if !s.Enabled {
		middleware.JSONResponse(w, http.StatusOK, resp)
		return
	}
	users, groupsOut, certsOut := []opt{}, []opt{}, []opt{}
	if list, err := h.auth.ListUsers(); err == nil {
		for _, u := range list {
			users = append(users, opt{u.ID, u.Username, u.Role})
		}
	}
	if list, err := h.db.ListGroups(); err == nil {
		for _, g := range list {
			groupsOut = append(groupsOut, opt{g.ID, g.Name, fmt.Sprintf("%d members", len(g.Members))})
		}
	}
	if list, err := h.clientCertList(); err == nil {
		for _, c := range list {
			if c.Status == "valid" {
				sub := "serial " + c.Serial
				if c.Username != "" {
					sub = c.Username + ", " + sub
				}
				certsOut = append(certsOut, opt{c.ID, c.CommonName, sub})
			}
		}
	}
	resp["users"], resp["groups"], resp["certs"] = users, groupsOut, certsOut
	middleware.JSONResponse(w, http.StatusOK, resp)
}

// exportClientAuth adds the names of a host's allowed users and groups and the serials
// of its allowed certificates: ids only mean something on this CMDdy.
func (h *Handler) exportClientAuth(a *models.HostClientAuth) *models.HostClientAuth {
	if a == nil || a.Mode == "" {
		return nil
	}
	out := *a
	if a.Mode != models.ClientAuthPicked {
		return &out
	}
	out.UserNames, out.GroupNames, out.CertSerials = []string{}, []string{}, []string{}
	want := func(ids []int64) map[int64]bool {
		m := map[int64]bool{}
		for _, id := range ids {
			m[id] = true
		}
		return m
	}
	if users, err := h.auth.ListUsers(); err == nil {
		w := want(a.Users)
		for _, u := range users {
			if w[u.ID] {
				out.UserNames = append(out.UserNames, u.Username)
			}
		}
	}
	if groups, err := h.db.ListGroups(); err == nil {
		w := want(a.Groups)
		for _, g := range groups {
			if w[g.ID] {
				out.GroupNames = append(out.GroupNames, g.Name)
			}
		}
	}
	if certs, err := h.db.ListClientCerts(); err == nil {
		w := want(a.Certs)
		for _, c := range certs {
			if w[c.ID] {
				out.CertSerials = append(out.CertSerials, c.Serial)
			}
		}
	}
	return &out
}

// importClientAuth maps an imported host's allowed clients to this CMDdy by name (users,
// groups) and serial (certificates). Ones that don't exist here are dropped; a host
// that allowed only some clients keeps doing so, so it never opens up to everyone.
func (h *Handler) importClientAuth(a *models.HostClientAuth) *models.HostClientAuth {
	if a == nil {
		return nil
	}
	out := &models.HostClientAuth{Mode: a.Mode, Users: []int64{}, Groups: []int64{}, Certs: []int64{}}
	if a.Mode != models.ClientAuthPicked {
		return out
	}
	names := func(l []string) map[string]bool {
		m := map[string]bool{}
		for _, s := range l {
			m[s] = true
		}
		return m
	}
	if users, err := h.auth.ListUsers(); err == nil {
		w := names(a.UserNames)
		for _, u := range users {
			if w[u.Username] {
				out.Users = append(out.Users, u.ID)
			}
		}
	}
	if groups, err := h.db.ListGroups(); err == nil {
		w := names(a.GroupNames)
		for _, g := range groups {
			if w[g.Name] {
				out.Groups = append(out.Groups, g.ID)
			}
		}
	}
	if certs, err := h.db.ListClientCerts(); err == nil {
		w := names(a.CertSerials)
		for _, c := range certs {
			if w[c.Serial] {
				out.Certs = append(out.Certs, c.ID)
			}
		}
	}
	return out
}

// clientCertsOn reports whether client certificates are turned on.
func (h *Handler) clientCertsOn() bool {
	s, err := h.db.GetClientCertSettings()
	return err == nil && s.Enabled
}
