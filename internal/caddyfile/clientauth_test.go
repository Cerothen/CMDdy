package caddyfile

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Client certificates: nothing while the feature is off; with it on, the host's tls block
// trusts the CMDdy CA with the revocation check, and the host refuses requests without a
// certificate (and, when it allows only some clients, everyone else).
func TestClientCertificates(t *testing.T) {
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	uid, _ := db.CreateUser("alice", "x", "viewer")
	other, _ := db.CreateUser("bob", "x", "viewer")
	g := models.UserGroup{Name: "ops", Members: []int64{other}}
	if err := db.SaveGroup(&g); err != nil {
		t.Fatal(err)
	}
	caID, _ := db.CreateClientCA(&models.ClientCA{Name: "CA", CertPEM: "C", Fingerprint: "f", NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}, "K")
	cid, _ := db.CreateClientCert(&models.ClientCert{CAID: caID, Serial: "123456789", CommonName: "dev", Fingerprint: "f", CertPEM: "P", NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)})
	mk := func(name string, a *models.HostClientAuth) {
		if _, err := db.CreateHost(&models.Host{Name: name, Hostnames: name + ".example.com", Type: "reverse_proxy", Enabled: true,
			Port80: true, Port443: true, DestScheme: "http", DestHost: "127.0.0.1", DestPort: "3000", TLSMode: "global", ClientAuth: a}); err != nil {
			t.Fatal(err)
		}
	}
	mk("open", nil)
	mk("any", &models.HostClientAuth{Mode: models.ClientAuthAny})
	mk("picked", &models.HostClientAuth{Mode: models.ClientAuthPicked, Users: []int64{0, uid}, Groups: []int64{g.ID}, Certs: []int64{cid}})
	mk("nobody", &models.HostClientAuth{Mode: models.ClientAuthPicked})

	gen := New(db, tmp, "http://127.0.0.1:2019")
	feats := AllFeatures()
	gen.SetFeatures(func() (Features, bool) { return feats, true })
	block := func(out, name string) string {
		i := strings.Index(out, name+".example.com {")
		if i < 0 {
			t.Fatalf("no block for %s:\n%s", name, out)
		}
		j := strings.Index(out[i:], "\n}\n")
		return out[i : i+j]
	}
	gen1 := func() string {
		out, err := gen.Generate()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Off (the default): no trace of the feature.
	if out := gen1(); strings.Contains(out, "client_auth") || strings.Contains(out, "client_cert") || strings.Contains(out, "client-ca") {
		t.Fatalf("client certificate config while the feature is off:\n%s", out)
	}

	// On, but the CA files aren't written yet: those hosts refuse everything.
	if err := db.SaveClientCertSettings(models.ClientCertSettings{Enabled: true, Days: 30}); err != nil {
		t.Fatal(err)
	}
	out := gen1()
	if b := block(out, "any"); strings.Contains(b, "client_auth") || !strings.Contains(b, "every request is refused") {
		t.Fatalf("no CA files: host should refuse all:\n%s", b)
	}

	dir := gen.ClientCADir()
	for _, f := range []string{ClientCAFile, ClientCRLFile} {
		if err := os.MkdirAll(gen.ClientCRLWorkDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out = gen1()
	if b := block(out, "open"); strings.Contains(b, "client_auth") || strings.Contains(b, "client_cert") {
		t.Fatalf("open host got client auth:\n%s", b)
	}
	anyB := block(out, "any")
	for _, want := range []string{"client_auth {", "mode require_and_verify", "trust_pool file " + filepath.ToSlash(filepath.Join(dir, ClientCAFile)),
		"verifier revocation {", "mode crl_only", "update_interval 1m", "crl_file " + filepath.ToSlash(filepath.Join(dir, ClientCRLFile)),
		`@cmddy_no_client_cert vars {http.request.tls.client.subject} ""`} {
		if !strings.Contains(anyB, want) {
			t.Errorf("any host lacks %q:\n%s", want, anyB)
		}
	}
	if strings.Contains(anyB, "cmddy_client_not_allowed") {
		t.Errorf("any host restricts clients:\n%s", anyB)
	}
	pb := block(out, "picked")
	want := "not vars {http.request.tls.client.san.uris.0} urn:cmddy:user:0 urn:cmddy:user:" + strconv.FormatInt(uid, 10) + " urn:cmddy:user:" + strconv.FormatInt(other, 10)
	if !strings.Contains(pb, want) || !strings.Contains(pb, "not vars {http.request.tls.client.serial} 123456789") {
		t.Errorf("picked host allow list (want %q):\n%s", want, pb)
	}
	if nb := block(out, "nobody"); !strings.Contains(nb, "No client is allowed") {
		t.Errorf("empty allow list must refuse all:\n%s", nb)
	}
	// Every host shares one identical client_auth block (one revocation checker in Caddy).
	if strings.Count(out, "verifier revocation {") != 3 {
		t.Errorf("expected 3 client_auth blocks")
	}

	// A build without the revocation plugin: refuse everything and report the plugin.
	feats.ClientRevocation = false
	out = gen1()
	if b := block(out, "any"); strings.Contains(b, "client_auth") || !strings.Contains(b, "every request is refused") {
		t.Fatalf("missing plugin must fail closed:\n%s", b)
	}
	found := false
	for _, m := range gen.MissingPlugins() {
		if m.Feature == "client_revocation" {
			found = true
		}
	}
	if !found {
		t.Error("missing plugin not reported")
	}
}
