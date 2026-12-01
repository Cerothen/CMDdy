package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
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
