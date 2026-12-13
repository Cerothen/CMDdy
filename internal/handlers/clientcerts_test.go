package handlers

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Client certificates through the API: the CA files appear only while the feature is on,
// issuing returns the key once, revoking updates the revocation list without a reload,
// and users see only their own certificates.
func TestClientCertAPI(t *testing.T) {
	h, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	dir := h.generator.ClientCADir()

	// Without the revocation plugin the feature can't be turned on.
	if !h.clientRevocationPlugin() {
		if rec := doJSON(mux, "PUT", "/api/client-certs/settings", `{"enabled":true,"days":30}`, admin, nil); rec.Code != 400 || !strings.Contains(rec.Body.String(), "revocation plugin") {
			t.Fatalf("enable without plugin: %d %s", rec.Code, rec.Body.String())
		}
	}
	if err := h.db.SaveClientCertSettings(models.ClientCertSettings{Enabled: true, Days: 30}); err != nil {
		t.Fatal(err)
	}
	if rec := doJSON(mux, "POST", "/api/client-certs", `{"common_name":"x"}`, admin, nil); rec.Code != 400 {
		t.Fatalf("issue without a CA: %d", rec.Code)
	}
	if rec := doJSON(mux, "POST", "/api/client-certs/ca", `{"name":"Home CA"}`, admin, nil); rec.Code != 200 {
		t.Fatalf("create CA: %d %s", rec.Code, rec.Body.String())
	}
	for _, f := range []string{caddyfile.ClientCAFile, caddyfile.ClientCRLFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s not written: %v", f, err)
		}
	}

	// Issue for the config.yaml admin (user 0) and for a viewer.
	rec := doJSON(mux, "POST", "/api/client-certs", `{"user_id":0,"password":"pw"}`, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("issue: %d %s", rec.Code, rec.Body.String())
	}
	var issued struct {
		Cert    models.ClientCert `json:"cert"`
		KeyPEM  string            `json:"key_pem"`
		P12     string            `json:"p12_base64"`
		P12Pass string            `json:"p12_password"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &issued)
	if issued.KeyPEM == "" || issued.P12 == "" || issued.P12Pass != "pw" || !issued.Cert.ConfigAdmin || issued.Cert.CommonName != "superadmin" || issued.Cert.CertPEM == "" {
		t.Fatalf("issue answer: %+v", issued)
	}
	viewer := login(t, mux, "viewer1", "pw1")
	users, _ := h.auth.ListUsers()
	var viewerID int64
	for _, u := range users {
		if u.Username == "viewer1" {
			viewerID = u.ID
		}
	}
	rec = doJSON(mux, "POST", "/api/client-certs", `{"user_id":`+itoa64(viewerID)+`,"csr":""}`, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("issue for viewer: %d %s", rec.Code, rec.Body.String())
	}
	var vc struct {
		Cert models.ClientCert `json:"cert"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &vc)

	// The viewer sees and downloads only their own certificate; the list is admin-only.
	var mine []models.ClientCert
	_ = json.Unmarshal(doJSON(mux, "GET", "/api/me/client-certs", "", viewer, nil).Body.Bytes(), &mine)
	if len(mine) != 1 || mine[0].ID != vc.Cert.ID || mine[0].CertPEM != "" {
		t.Fatalf("own certificates: %+v", mine)
	}
	if rec := doJSON(mux, "GET", "/api/client-certs/"+itoa64(issued.Cert.ID)+"/pem", "", viewer, nil); rec.Code != 404 {
		t.Fatalf("viewer downloaded someone else's certificate: %d", rec.Code)
	}
	if rec := doJSON(mux, "GET", "/api/client-certs/"+itoa64(vc.Cert.ID)+"/pem", "", viewer, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("viewer download: %d", rec.Code)
	}
	if rec := doJSON(mux, "GET", "/api/client-certs", "", viewer, nil); rec.Code != 403 {
		t.Fatalf("viewer listed all certificates: %d", rec.Code)
	}

	// Revoking writes the serial into the revocation list.
	if rec := doJSON(mux, "POST", "/api/client-certs/"+itoa64(issued.Cert.ID)+"/revoke", `{"reason":"lost"}`, admin, nil); rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(filepath.Join(dir, caddyfile.ClientCRLFile))
	b, _ := pem.Decode(data)
	crl, err := x509.ParseRevocationList(b.Bytes)
	if err != nil || len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.String() != issued.Cert.Serial {
		t.Fatalf("CRL after revoke: %+v %v", crl, err)
	}
	if rec := doJSON(mux, "DELETE", "/api/client-certs/"+itoa64(issued.Cert.ID), "", admin, nil); rec.Code != 400 {
		t.Fatalf("deleted a revoked, unexpired certificate: %d", rec.Code)
	}

	// Turning the feature off removes the CA files.
	if rec := doJSON(mux, "PUT", "/api/client-certs/settings", `{"enabled":false,"days":30}`, admin, nil); rec.Code != 200 {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("CA folder kept while off: %v", err)
	}

	// Full backups keep the CA and the certificates (snapshots don't).
	rec = doJSON(mux, "GET", "/api/backup", "", admin, nil)
	if rec.Code != 200 {
		t.Fatalf("backup: %d", rec.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "backup.db")
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "data/") && strings.HasSuffix(f.Name, ".db") {
			rc, _ := f.Open()
			data, _ := io.ReadAll(rc)
			rc.Close()
			if err := os.WriteFile(restored, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	bdb, err := database.New(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer bdb.Close()
	if certs, err := bdb.ListClientCerts(); err != nil || len(certs) != 2 {
		t.Fatalf("backup certificates: %d %v", len(certs), err)
	}
	// The CA key is sealed with secret.key, so the backup must carry the key too.
	hasKey := false
	for _, f := range zr.File {
		hasKey = hasKey || strings.HasSuffix(f.Name, "secret.key")
	}
	if !hasKey {
		t.Fatal("backup lacks secret.key")
	}
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Exported hosts carry allowed clients by name; an import maps them to this CMDdy and
// keeps a restricted host restricted when nothing matches.
func TestClientAuthExportImport(t *testing.T) {
	h, _ := routeTestServer(t)
	users, _ := h.auth.ListUsers()
	var viewerID int64
	for _, u := range users {
		if u.Username == "viewer1" {
			viewerID = u.ID
		}
	}
	g := models.UserGroup{Name: "ops"}
	if err := h.db.SaveGroup(&g); err != nil {
		t.Fatal(err)
	}
	out := h.exportClientAuth(&models.HostClientAuth{Mode: models.ClientAuthPicked, Users: []int64{0, viewerID}, Groups: []int64{g.ID}})
	if strings.Join(out.UserNames, ",") != "superadmin,viewer1" || strings.Join(out.GroupNames, ",") != "ops" {
		t.Fatalf("export names: %+v", out)
	}
	in := h.importClientAuth(&models.HostClientAuth{Mode: models.ClientAuthPicked, Users: []int64{4242}, UserNames: []string{"viewer1", "nobody"}, GroupNames: []string{"ops"}})
	if in.Mode != models.ClientAuthPicked || len(in.Users) != 1 || in.Users[0] != viewerID || len(in.Groups) != 1 || in.Groups[0] != g.ID {
		t.Fatalf("import mapping: %+v", in)
	}
	if in := h.importClientAuth(&models.HostClientAuth{Mode: models.ClientAuthPicked, Users: []int64{1}}); in.Mode != models.ClientAuthPicked || len(in.Users) != 0 {
		t.Fatalf("ids from another CMDdy must not be trusted: %+v", in)
	}
	if out := h.exportClientAuth(&models.HostClientAuth{}); out != nil {
		t.Fatalf("off exports nothing: %+v", out)
	}
}
