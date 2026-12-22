package handlers

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

// selfSigned returns a PEM certificate and key for names, valid for life from now.
func selfSigned(t *testing.T, life time.Duration, names ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(life)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

// storeCert writes a certificate into the Caddy storage the server reports and returns its id.
func storeCert(t *testing.T, mux http.Handler, c *http.Cookie, name string, dns ...string) string {
	t.Helper()
	_, b := call20(t, mux, c, "GET", "/api/certs", "")
	var resp struct {
		Storage struct {
			Dir string `json:"dir"`
		} `json:"storage"`
	}
	if err := json.Unmarshal(b, &resp); err != nil || resp.Storage.Dir == "" {
		t.Fatalf("no storage dir: %s", b)
	}
	issuer := "acme-v02.api.letsencrypt.org-directory"
	dir := filepath.Join(resp.Storage.Dir, "certificates", issuer, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	crt, key := selfSigned(t, 90*24*time.Hour, dns...)
	_ = os.WriteFile(filepath.Join(dir, name+".crt"), crt, 0o600)
	_ = os.WriteFile(filepath.Join(dir, name+".key"), key, 0o600)
	return issuer + "/" + name
}

func certIDs(t *testing.T, mux http.Handler, c *http.Cookie) map[string]bool {
	t.Helper()
	_, b := call20(t, mux, c, "GET", "/api/certs", "")
	var resp struct {
		Certificates []struct {
			ID string `json:"id"`
		} `json:"certificates"`
	}
	_ = json.Unmarshal(b, &resp)
	ids := map[string]bool{}
	for _, x := range resp.Certificates {
		ids[x.ID] = true
	}
	return ids
}

// Deleting a stored certificate moves it out of storage; deleting a wildcard can take its certificate along.
func TestDeleteCertificates(t *testing.T) {
	mux, c := round20Server(t)
	id := storeCert(t, mux, c, "app.example.com", "app.example.com")
	if !certIDs(t, mux, c)[id] {
		t.Fatal("stored certificate not listed")
	}
	if code, b := call20(t, mux, c, "DELETE", "/api/certs?id="+id, ""); code != http.StatusOK {
		t.Fatalf("delete: %d %s", code, b)
	}
	if certIDs(t, mux, c)[id] {
		t.Fatal("certificate still listed after delete")
	}
	if code, _ := call20(t, mux, c, "DELETE", "/api/certs?id=../../etc", ""); code != http.StatusNotFound {
		t.Fatalf("bad id: %d", code)
	}

	wid := storeCert(t, mux, c, "wildcard_.example.org", "*.example.org")
	code, b := call20(t, mux, c, "POST", "/api/wildcards", `{"domain":"example.org"}`)
	if code != http.StatusCreated {
		t.Fatalf("wildcard: %d %s", code, b)
	}
	var wc struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(b, &wc)
	// Its name can be picked for a dynamic DNS updater.
	if code, b := call20(t, mux, c, "GET", "/api/ddns", ""); code != http.StatusOK || !strings.Contains(string(b), `{"host":"Wildcard certificate","name":"*.example.org"}`) {
		t.Fatalf("dynamic DNS hostnames: %d %s", code, b)
	}
	if code, b := call20(t, mux, c, "DELETE", "/api/wildcards/"+itoa(wc.ID)+"?certificate=1", ""); code != http.StatusOK {
		t.Fatalf("delete wildcard: %d %s", code, b)
	}
	if certIDs(t, mux, c)[wid] {
		t.Fatal("wildcard certificate still in storage")
	}
}

// /api/status says when HTTPS is forced for every host, so the host editor can grey out its own toggle.
func TestStatusGlobalForceHTTPS(t *testing.T) {
	mux, c := round20Server(t)
	get := func() bool {
		code, b := call20(t, mux, c, "GET", "/api/status", "")
		if code != http.StatusOK {
			t.Fatalf("status: %d %s", code, b)
		}
		var st struct {
			Force *bool `json:"global_force_https"`
		}
		if err := json.Unmarshal(b, &st); err != nil || st.Force == nil {
			t.Fatalf("no global_force_https in %s", b)
		}
		return *st.Force
	}
	if get() {
		t.Fatal("forced before it was turned on")
	}
	if code, b := call20(t, mux, c, "PUT", "/api/settings", `{"global_force_https":true}`); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, b)
	}
	if !get() {
		t.Fatal("not reported as forced")
	}
}

// The renewal window is saved, validated and kept when a client leaves it out.
func TestTLSRenewalWindow(t *testing.T) {
	mux, c := round20Server(t)
	if code, b := call20(t, mux, c, "PUT", "/api/tls", `{"cert_authority":"production","renewal_window_ratio":0.5}`); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "PUT", "/api/tls", `{"cert_authority":"production","renewal_window_ratio":1.5}`); code != http.StatusBadRequest {
		t.Fatalf("out of range accepted: %d", code)
	}
	if code, b := call20(t, mux, c, "PUT", "/api/tls", `{"cert_authority":"production","acme_email":"a@example.com"}`); code != http.StatusOK {
		t.Fatalf("save without ratio: %d %s", code, b)
	}
	_, b := call20(t, mux, c, "GET", "/api/tls", "")
	var tc struct {
		Ratio float64 `json:"renewal_window_ratio"`
	}
	_ = json.Unmarshal(b, &tc)
	if tc.Ratio != 0.5 {
		t.Fatalf("ratio = %v, want 0.5 kept", tc.Ratio)
	}
}

// A larger renewal window warns earlier, staying below the point where Caddy renews.
func TestExpiryThresholdFollowsRenewalWindow(t *testing.T) {
	now := time.Now()
	c := &x509.Certificate{NotBefore: now, NotAfter: now.Add(100 * time.Hour)}
	if got := expiryThreshold(c, 0, 0.5); got < 30*time.Hour-time.Second || got > 30*time.Hour+time.Second {
		t.Fatalf("ratio 0.5: %v", got)
	}
	if got := expiryThreshold(c, 0, 1.0/3); got != 20*time.Hour {
		t.Fatalf("default ratio: %v", got)
	}
}

// Several DNS-01 providers: the first is the default, wildcards pick one, secrets stay masked.
func TestDNSProvidersAPI(t *testing.T) {
	mux, c := round20Server(t)
	code, b := call20(t, mux, c, "POST", "/api/dns-providers", `{"name":"Main","provider":"cloudflare","credentials":"{\"api_token\":\"secret-a\"}"}`)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, b)
	}
	var p1 struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(b, &p1)
	code, b = call20(t, mux, c, "POST", "/api/dns-providers", `{"name":"Second","provider":"cloudflare","credentials":"{\"api_token\":\"secret-b\"}"}`)
	if code != http.StatusCreated {
		t.Fatalf("create 2: %d %s", code, b)
	}
	var p2 struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(b, &p2)
	_, b = call20(t, mux, c, "GET", "/api/tls", "")
	var tc struct {
		Provider string `json:"dns_provider"`
		ID       int64  `json:"dns_provider_id"`
	}
	_ = json.Unmarshal(b, &tc)
	if tc.Provider != "cloudflare" || tc.ID != p1.ID {
		t.Fatalf("default = %+v, want first provider", tc)
	}
	_, b = call20(t, mux, c, "GET", "/api/dns-providers", "")
	if bytesContain(b, "secret-a") || bytesContain(b, "secret-b") {
		t.Fatalf("secrets not masked: %s", b)
	}
	if code, b := call20(t, mux, c, "POST", "/api/wildcards", `{"domain":"example.net","dns_provider_id":`+itoa(p2.ID)+`}`); code != http.StatusCreated {
		t.Fatalf("wildcard: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "POST", "/api/wildcards", `{"domain":"example.edu","dns_provider_id":999}`); code != http.StatusBadRequest {
		t.Fatalf("unknown provider accepted: %d", code)
	}
	// Saving the TLS settings with the masked value keeps the secret.
	if code, b := call20(t, mux, c, "PUT", "/api/dns-providers/"+itoa(p2.ID), `{"name":"Second","provider":"cloudflare","credentials":"{\"api_token\":\"********\"}"}`); code != http.StatusOK {
		t.Fatalf("update: %d %s", code, b)
	}
	if code, b := call20(t, mux, c, "PUT", "/api/tls", `{"cert_authority":"production","dns_provider_id":`+itoa(p2.ID)+`}`); code != http.StatusOK {
		t.Fatalf("set default: %d %s", code, b)
	}
	_, b = call20(t, mux, c, "GET", "/api/dns-providers", "")
	var list []struct {
		ID      int64 `json:"id"`
		Default bool  `json:"default"`
	}
	_ = json.Unmarshal(b, &list)
	for _, p := range list {
		if p.Default != (p.ID == p2.ID) {
			t.Fatalf("default flag wrong: %s", b)
		}
	}
}

func bytesContain(b []byte, s string) bool { return strings.Contains(string(b), s) }

// handlerServer is round20Server that also returns the handler.
func handlerServer(t *testing.T) (*Handler, http.Handler, *http.Cookie) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	h := New(db, auth.New(db, "admin", string(hash)), caddy.NewSupervisor("caddy", "http://localhost:2019", tmp, db),
		caddy.NewMetricsCollector("http://localhost:2019"), caddyfile.New(db, tmp, "http://localhost:2019"),
		plugins.New(db, "go", "xcaddy", "caddy", tmp), audit.New(db))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"admin","password":"secret123"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	return h, mux, rec.Result().Cookies()[0]
}

// Imported certificates: validated, written for Caddy, listed with their hosts, protected
// from deletion while used, and included in the expiry warnings.
func TestImportCustomCertificate(t *testing.T) {
	h, mux, c := handlerServer(t)
	crt, key := selfSigned(t, 10*24*time.Hour, "shop.example.com")
	_, otherKey := selfSigned(t, 10*24*time.Hour, "other.example.com")
	body := func(name string, crt, key []byte) string {
		b, _ := json.Marshal(map[string]string{"name": name, "cert": string(crt), "key": string(key)})
		return string(b)
	}
	if code, _ := call20(t, mux, c, "POST", "/api/custom-certs", body("bad", crt, otherKey)); code != http.StatusBadRequest {
		t.Fatalf("mismatched key accepted: %d", code)
	}
	if code, _ := call20(t, mux, c, "POST", "/api/custom-certs", body("der", []byte("\x30\x82binary"), key)); code != http.StatusBadRequest {
		t.Fatalf("non-PEM accepted: %d", code)
	}
	code, b := call20(t, mux, c, "POST", "/api/custom-certs", body("", crt, key))
	if code != http.StatusCreated {
		t.Fatalf("import: %d %s", code, b)
	}
	var cc struct {
		ID       int64  `json:"id"`
		Name     string `json:"name"`
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
		Status   string `json:"status"`
	}
	_ = json.Unmarshal(b, &cc)
	if cc.Name != "shop.example.com" || cc.Status != "expiring" {
		t.Fatalf("imported = %+v", cc)
	}
	if got, err := os.ReadFile(cc.KeyFile); err != nil || !strings.Contains(string(got), "PRIVATE KEY") {
		t.Fatalf("key file: %v", err)
	}
	hb, _ := json.Marshal(map[string]any{"name": "Shop", "hostnames": "shop.example.com", "type": "reverse_proxy", "dest_host": "127.0.0.1", "dest_port": "80",
		"tls_mode": "custom", "tls_cert_file": cc.CertFile, "tls_key_file": cc.KeyFile, "port_443": true, "enabled": true})
	if code, b := call20(t, mux, c, "POST", "/api/hosts", string(hb)); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("host: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "DELETE", "/api/custom-certs/"+itoa(cc.ID), ""); code != http.StatusConflict {
		t.Fatalf("delete while used: %d", code)
	}
	_, b = call20(t, mux, c, "GET", "/api/custom-certs", "")
	if !strings.Contains(string(b), `"name":"Shop"`) {
		t.Fatalf("host not listed: %s", b)
	}
	imp := h.importedCerts()
	if len(imp) != 1 || imp[0].Imported != "shop.example.com" || imp[0].AutoRenews {
		t.Fatalf("imported for expiry checks = %+v", imp)
	}
}

// The language is part of the user's profile, and an admin can set a user's theme and
// language, see their tokens and remove their two-factor sign-in.
func TestUserLanguageAndAdminAccountControls(t *testing.T) {
	h, mux, c := handlerServer(t)
	if code, b := call20(t, mux, c, "PUT", "/api/me/language", `{"language":"fr"}`); code != http.StatusOK {
		t.Fatalf("me language: %d %s", code, b)
	}
	if code, _ := call20(t, mux, c, "PUT", "/api/me/language", `{"language":"<script>"}`); code != http.StatusBadRequest {
		t.Fatalf("bad language accepted: %d", code)
	}
	_, b := call20(t, mux, c, "GET", "/api/me", "")
	if !strings.Contains(string(b), `"language":"fr"`) {
		t.Fatalf("me: %s", b)
	}
	if code, b := call20(t, mux, c, "POST", "/api/users", `{"username":"bob","password":"bob-password-1","role":"viewer"}`); code != http.StatusCreated {
		t.Fatalf("create user: %d %s", code, b)
	}
	u, err := h.db.GetUserByUsername("bob")
	if err != nil || u == nil {
		t.Fatalf("user: %v", err)
	}
	id := itoa(u.ID)
	if code, b := call20(t, mux, c, "PUT", "/api/users/"+id+"/prefs", `{"theme":"granite","language":"de"}`); code != http.StatusOK {
		t.Fatalf("prefs: %d %s", code, b)
	}
	code, b := call20(t, mux, c, "GET", "/api/users/"+id+"/account", "")
	if code != http.StatusOK || !strings.Contains(string(b), `"theme":"granite"`) || !strings.Contains(string(b), `"language":"de"`) || !strings.Contains(string(b), `"tokens":[]`) {
		t.Fatalf("account: %d %s", code, b)
	}
	if code, b := call20(t, mux, c, "DELETE", "/api/users/"+id+"/2fa", ""); code != http.StatusOK {
		t.Fatalf("reset 2fa: %d %s", code, b)
	}
}

// The Sites & Routes list options are saved globally, and ?routes=1 adds route summaries.
func TestSiteListSettingsAndRouteSummaries(t *testing.T) {
	mux, c := round20Server(t)
	_, b := call20(t, mux, c, "GET", "/api/site-list", "")
	if !strings.Contains(string(b), `"notes":true`) || !strings.Contains(string(b), `"routes":false`) {
		t.Fatalf("defaults: %s", b)
	}
	if code, b := call20(t, mux, c, "PUT", "/api/settings/site-list", `{"notes":false,"routes":true}`); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, b)
	}
	_, b = call20(t, mux, c, "GET", "/api/site-list", "")
	if !strings.Contains(string(b), `"notes":false`) || !strings.Contains(string(b), `"routes":true`) || !strings.Contains(string(b), `"badges":true`) {
		t.Fatalf("saved: %s", b)
	}
	code, b := call20(t, mux, c, "POST", "/api/hosts", `{"name":"App","hostnames":"app.example.com","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"80"}`)
	if code != http.StatusCreated {
		t.Fatalf("host: %d %s", code, b)
	}
	var host struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(b, &host)
	if code, b := call20(t, mux, c, "POST", "/api/hosts/"+itoa(host.ID)+"/routes", `{"path_matcher":"/api/*","type":"reverse_proxy","dest_host":"10.0.0.2","dest_port":"9000"}`); code != http.StatusCreated {
		t.Fatalf("route: %d %s", code, b)
	}
	_, b = call20(t, mux, c, "GET", "/api/hosts", "")
	if strings.Contains(string(b), `"routes":[`) {
		t.Fatalf("routes without ?routes=1: %s", b)
	}
	_, b = call20(t, mux, c, "GET", "/api/hosts?routes=1", "")
	if !strings.Contains(string(b), `"path_matcher":"/api/*"`) || strings.Contains(string(b), `"access":`) {
		t.Fatalf("route summaries: %s", b)
	}
}
