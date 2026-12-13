package database

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// v19: a v18 database gets the client certificate tables and settings (off by default).
func TestClientCertsMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d19.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TABLE host_client_auth_certs`, `DROP TABLE host_client_auth_groups`, `DROP TABLE host_client_auth_users`,
		`DROP TABLE host_client_auth`, `DROP TRIGGER trg_client_certs_user_delete`, `DROP TABLE client_certs`, `DROP TABLE client_cas`,
		`ALTER TABLE global_settings DROP COLUMN client_certs_enabled`, `ALTER TABLE global_settings DROP COLUMN client_cert_days`, `PRAGMA user_version = 18`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(s, err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if v := db.SchemaVersion(); v != SchemaVersion {
		t.Fatalf("version %d", v)
	}
	s, err := db.GetClientCertSettings()
	if err != nil || s.Enabled || s.Days != 365 {
		t.Fatalf("settings after upgrade: %+v %v", s, err)
	}
	if b := SchemaBackups(path); len(b) == 0 {
		t.Error("no pre-migration backup")
	}
}

func clientCertDB(t *testing.T) *DB {
	t.Helper()
	db, err := New(filepath.Join(t.TempDir(), "cc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func newClientCA(t *testing.T, db *DB) int64 {
	t.Helper()
	id, err := db.CreateClientCA(&models.ClientCA{Name: "CA", CertPEM: "CERT", Fingerprint: "ff", NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}, "KEY-PEM")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The CA key is sealed at rest; a new CA replaces the active one.
func TestClientCASealed(t *testing.T) {
	db := clientCertDB(t)
	first := newClientCA(t, db)
	var raw string
	if err := db.conn.QueryRow(`SELECT key_sealed FROM client_cas WHERE id = ?`, first).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, sealedPrefix) || strings.Contains(raw, "KEY-PEM") {
		t.Fatalf("CA key stored in the clear: %q", raw)
	}
	ca, key, err := db.ActiveClientCA()
	if err != nil || ca == nil || ca.ID != first || key != "KEY-PEM" {
		t.Fatalf("active CA: %+v %q %v", ca, key, err)
	}
	second := newClientCA(t, db)
	if ca, _, _ := db.ActiveClientCA(); ca == nil || ca.ID != second {
		t.Fatalf("new CA not active: %+v", ca)
	}
	if n1, _ := db.NextCRLNumber(second); n1 != 1 {
		t.Fatalf("first CRL number %d", n1)
	}
	if n2, _ := db.NextCRLNumber(second); n2 != 2 {
		t.Fatalf("second CRL number %d", n2)
	}
}

// Certificates: status, revocation list, deletion rules, and revocation with their user.
func TestClientCertLifecycle(t *testing.T) {
	db := clientCertDB(t)
	ca := newClientCA(t, db)
	uid, err := db.CreateUser("alice", "x", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(serial string, user *int64, admin bool, notAfter time.Time) int64 {
		id, err := db.CreateClientCert(&models.ClientCert{CAID: ca, Serial: serial, CommonName: "c" + serial, UserID: user, ConfigAdmin: admin,
			Fingerprint: "f" + serial, CertPEM: "PEM", NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	valid := mk("1", &uid, false, time.Now().Add(time.Hour))
	expired := mk("2", nil, false, time.Now().Add(-time.Minute))
	adminCert := mk("3", nil, true, time.Now().Add(time.Hour))

	c, _ := db.GetClientCert(valid)
	if c.Status != "valid" || c.Username != "alice" || c.OwnerID() != uid {
		t.Fatalf("valid cert: %+v", c)
	}
	if c, _ := db.GetClientCert(expired); c.Status != "expired" {
		t.Fatalf("expired cert: %+v", c)
	}
	if c, _ := db.GetClientCert(adminCert); c.OwnerID() != 0 || c.UserID != nil {
		t.Fatalf("config admin cert: %+v", c)
	}
	// Only expired certificates (or a replaced CA's) can be deleted.
	if ok, _ := db.DeleteClientCert(valid); ok {
		t.Fatal("deleted a valid certificate")
	}
	if ok, _ := db.DeleteClientCert(expired); !ok {
		t.Fatal("could not delete an expired certificate")
	}
	if ok, _ := db.RevokeClientCert(adminCert, "lost"); !ok {
		t.Fatal("revoke failed")
	}
	if ok, _ := db.RevokeClientCert(adminCert, "again"); ok {
		t.Fatal("revoked twice")
	}
	if ok, _ := db.DeleteClientCert(adminCert); ok {
		t.Fatal("deleted a revoked, unexpired certificate (it would leave the CRL)")
	}
	serials, _, err := db.RevokedClientSerials(ca)
	if err != nil || len(serials) != 1 || serials[0] != "3" {
		t.Fatalf("revoked serials %v %v", serials, err)
	}
	// Deleting the user revokes their certificate and unlinks it.
	if err := db.DeleteUser(uid); err != nil {
		t.Fatal(err)
	}
	c, _ = db.GetClientCert(valid)
	if c.Status != "revoked" || c.RevokeReason != "user deleted" || c.UserID != nil {
		t.Fatalf("after user delete: %+v", c)
	}
	// A replaced CA's certificates are untrusted and can be deleted.
	newClientCA(t, db)
	if c, _ := db.GetClientCert(valid); c.Status != "revoked" {
		t.Fatalf("revoked stays revoked: %+v", c)
	}
	if ok, _ := db.DeleteClientCert(valid); !ok {
		t.Fatal("could not delete a replaced CA's certificate")
	}
}

// A host's requirement and allowed clients go with the host, users, groups and certificates.
func TestHostClientAuth(t *testing.T) {
	db := clientCertDB(t)
	ca := newClientCA(t, db)
	uid, _ := db.CreateUser("bob", "x", "viewer")
	g := models.UserGroup{Name: "ops", Members: []int64{uid}}
	if err := db.SaveGroup(&g); err != nil {
		t.Fatal(err)
	}
	cid, _ := db.CreateClientCert(&models.ClientCert{CAID: ca, Serial: "9", CommonName: "x", Fingerprint: "f", CertPEM: "P", NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)})
	hid, err := db.CreateHost(&models.Host{Name: "h", Hostnames: "h.example.com", Type: "reverse_proxy", Enabled: true,
		ClientAuth: &models.HostClientAuth{Mode: models.ClientAuthPicked, Users: []int64{0, uid}, Groups: []int64{g.ID}, Certs: []int64{cid}}})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := db.GetHost(hid)
	a := h.ClientAuth
	if a == nil || a.Mode != models.ClientAuthPicked || len(a.Users) != 2 || a.Users[0] != 0 || len(a.Groups) != 1 || len(a.Certs) != 1 {
		t.Fatalf("loaded %+v", a)
	}
	// An update without client_auth keeps it; an empty mode removes it.
	h.ClientAuth = nil
	if err := db.UpdateHost(h); err != nil {
		t.Fatal(err)
	}
	if h, _ = db.GetHost(hid); h.ClientAuth.Mode != models.ClientAuthPicked {
		t.Fatalf("lost on update: %+v", h.ClientAuth)
	}
	// Deleting the user, group or certificate removes it from the host.
	_ = db.DeleteUser(uid)
	_ = db.DeleteGroup(g.ID)
	if _, err := db.conn.Exec(`DELETE FROM client_certs WHERE id = ?`, cid); err != nil {
		t.Fatal(err)
	}
	if h, _ = db.GetHost(hid); len(h.ClientAuth.Users) != 1 || len(h.ClientAuth.Groups) != 0 || len(h.ClientAuth.Certs) != 0 {
		t.Fatalf("after deletes: %+v", h.ClientAuth)
	}
	h.ClientAuth = &models.HostClientAuth{}
	if err := db.UpdateHost(h); err != nil {
		t.Fatal(err)
	}
	all, _ := db.ListHostClientAuth()
	if len(all) != 0 {
		t.Fatalf("not removed: %+v", all)
	}
	// Linking a user that doesn't exist fails.
	h.ClientAuth = &models.HostClientAuth{Mode: models.ClientAuthPicked, Users: []int64{999}}
	if err := db.UpdateHost(h); err == nil {
		t.Fatal("linked a missing user")
	}
}
