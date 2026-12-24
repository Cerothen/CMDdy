package handlers

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/opnsense"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

type uploadAnswer struct {
	ID          string            `json:"id"`
	SameInstall bool              `json:"same_install"`
	Parts       []restorePartInfo `json:"parts"`
}

func (a uploadAnswer) part(t *testing.T, key string) restorePartInfo {
	t.Helper()
	for _, p := range a.Parts {
		if p.Key == key {
			return p
		}
	}
	t.Fatalf("no part %s", key)
	return restorePartInfo{}
}

func uploadBackup(t *testing.T, mux *http.ServeMux, ck *http.Cookie, data []byte) uploadAnswer {
	t.Helper()
	var a uploadAnswer
	if err := json.Unmarshal([]byte(expect(t, mux, ck, "POST", "/api/backup/upload", string(data), http.StatusOK)), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// otherPlatform returns the backup as if it was made on another kind of system.
func otherPlatform(t *testing.T, data []byte) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		if f.Name == backupManifestName {
			b = bytes.Replace(b, []byte(plugins.TargetPlatform()), []byte("plan9/mips"), 1)
		}
		w, _ := zw.Create(f.Name)
		_, _ = w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// A backup of one system is restored in part on another, which keeps what is its own.
func TestRestoreBackupParts(t *testing.T) {
	old, oldMux := routeTestServer(t)
	ck := login(t, oldMux, "superadmin", "secret123")
	create(t, oldMux, ck, "/api/hosts", `{"name":"App","hostnames":"app.example.com","type":"reverse_proxy","enabled":true,"port_443":true,"dest_scheme":"http","dest_host":"127.0.0.1","dest_port":"3000"}`)
	put := func(h *Handler, name, text string) {
		t.Helper()
		p := filepath.Join(h.dataDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cert := "caddy/data/caddy/certificates/ca/app.example.com/app.example.com.crt"
	put(old, cert, "old cert")
	put(old, "tunnel/id_tunnel", "old key")
	put(old, "bin/caddy_std_20260101-000000", "a build")
	backup := doJSON(oldMux, "GET", "/api/backup?binaries=1", "", ck, nil).Body.Bytes()

	h, mux := routeTestServer(t)
	h.generator.SetOPNsense(&opnsense.WebPorts{HTTPPort: 8080, HTTPSPort: 9443})
	ck = login(t, mux, "superadmin", "secret123")
	put(h, cert, "new cert")
	a := uploadBackup(t, mux, ck, otherPlatform(t, backup))
	if a.SameInstall {
		t.Error("another installation's backup taken for this one's")
	}
	if p := a.part(t, partBinaries); p.Available || !strings.Contains(p.Reason, "plan9/mips") {
		t.Errorf("builds of another platform: %+v", p)
	}
	if p := a.part(t, database.PartPorts); p.Available {
		t.Errorf("ports offered while OPNsense sets them: %+v", p)
	}
	if p := a.part(t, database.PartHosts); !p.Available || !p.Default || !strings.HasPrefix(p.Detail, "1 host,") {
		t.Errorf("hosts: %+v", p)
	}
	if p := a.part(t, database.PartUsers); !p.Available || p.Default {
		t.Errorf("users: %+v", p)
	}
	expect(t, mux, ck, "POST", "/api/backup/restore", `{"id":"`+a.ID+`","parts":["ports"]}`, http.StatusBadRequest)
	expect(t, mux, ck, "POST", "/api/backup/restore", `{"id":"nope","parts":["hosts"]}`, http.StatusNotFound)
	body := expect(t, mux, ck, "POST", "/api/backup/restore", `{"id":"`+a.ID+`","parts":["hosts","certificates"],"pause":true}`, http.StatusOK)
	if !strings.Contains(body, "localhost") {
		t.Errorf("no note about the host on localhost: %s", body)
	}

	hosts, err := h.db.ListHosts()
	if err != nil || len(hosts) != 1 || hosts[0].Name != "App" || !hosts[0].Pending {
		t.Fatalf("hosts: %+v %v", hosts, err)
	}
	for _, l := range hosts[0].Listeners {
		if l.Scheme == "https" && l.Port != "9443" {
			t.Errorf("listener kept the old main port: %+v", l)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(h.dataDir, filepath.FromSlash(cert))); string(b) != "old cert" {
		t.Errorf("certificate not restored: %q", b)
	}
	if _, err := os.Stat(filepath.Join(h.dataDir, "tunnel", "id_tunnel")); err == nil {
		t.Error("the tunnel key was restored without its part")
	}
	saved, _ := filepath.Glob(filepath.Join(h.dataDir, restoreCopiesDir, "*", "files", "data", filepath.FromSlash(cert)))
	if len(saved) != 1 {
		t.Errorf("the replaced certificate was not kept: %v", saved)
	}
	// The upload is gone once it was used.
	expect(t, mux, ck, "POST", "/api/backup/restore", `{"id":"`+a.ID+`","parts":["hosts"]}`, http.StatusNotFound)
	if left, _ := filepath.Glob(filepath.Join(h.restoreTmpDir(), "restore-*")); len(left) != 0 {
		t.Errorf("upload left behind: %v", left)
	}
}

func TestUploadBackupRefused(t *testing.T) {
	h, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	expect(t, mux, ck, "POST", "/api/backup/upload", "not a zip", http.StatusBadRequest)
	var empty bytes.Buffer
	zw := zip.NewWriter(&empty)
	_, _ = zw.Create("data/x.txt")
	_ = zw.Close()
	expect(t, mux, ck, "POST", "/api/backup/upload", empty.String(), http.StatusBadRequest)
	expect(t, mux, login(t, mux, "viewer1", "pw1"), "POST", "/api/backup/upload", "x", http.StatusForbidden)

	a := uploadBackup(t, mux, ck, doJSON(mux, "GET", "/api/backup", "", ck, nil).Body.Bytes())
	if !a.SameInstall {
		t.Error("this installation's own backup not recognised")
	}
	expect(t, mux, ck, "DELETE", "/api/backup/upload/"+a.ID, "", http.StatusOK)
	if left, _ := filepath.Glob(filepath.Join(h.restoreTmpDir(), "restore-*")); len(left) != 0 {
		t.Errorf("uploads left behind: %v", left)
	}
}

// Names in a zip can't lead outside the folders a part restores.
func TestBackupFileNames(t *testing.T) {
	h, _ := routeTestServer(t)
	m := backupManifest{Storage: defaultStorageDir}
	for name, want := range map[string]string{
		"data/tunnel/id_tunnel": database.PartTunnels, "data/team.basicauth": database.PartHosts, "data/geoip/a.mmdb": database.PartGeoIP,
		"data/caddy/data/caddy/pki/authorities/local/root.crt": database.PartCertificates, "data/bin/caddy_std_20260101-000000": partBinaries,
		"data/tunnel/../../etc/passwd": "", "/etc/passwd": "", `data/tunnel/..\..\x`: "", "data/secret.key": "", "data/requests.db": "",
		"data/caddy/data/caddy/../../../secret.key": "", "data/bin/evil": "", "data/tunnel/tunnel.log": "", "config.yaml": "",
	} {
		if part, _ := h.backupFile(m, &zip.File{FileHeader: zip.FileHeader{Name: name}}); part != want {
			t.Errorf("%s belongs to %q, want %q", name, part, want)
		}
	}
}
