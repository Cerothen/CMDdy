package portagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testEntry(t *testing.T, name string) TunnelEntry {
	t.Helper()
	priv, _, err1 := GenerateWGKey()
	_, peer, err2 := GenerateWGKey()
	host, _, err3 := GenerateSSHKey("h")
	_, login, err4 := GenerateSSHKey("c")
	for _, err := range []error{err1, err2, err3, err4} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return TunnelEntry{Name: name, Config: Config{PrivateKey: priv, Address: "172.27.232.2", PeerKey: peer, PeerIP: "172.27.232.1", Port: 51820, HostKey: host, ClientKey: login}}
}

func TestConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.json")
	f := File{Port: 51820}
	one, two := testEntry(t, "one"), testEntry(t, "two")
	one.AllowHosts = []string{"*.one.test"}
	if f.Import(one) || f.Import(two) {
		t.Error("new tunnels were reported as updates")
	}
	// Importing the same agent key again updates it and keeps the owner's limit.
	again := one
	again.AllowHosts, again.PeerIP = nil, "10.0.0.1"
	if !f.Import(again) || len(f.Tunnels) != 2 {
		t.Fatalf("import again: %d tunnels", len(f.Tunnels))
	}
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(path)
	if err != nil || len(got.Tunnels) != 2 || got.Tunnels[0].PeerIP != "10.0.0.1" || len(got.Tunnels[0].AllowHosts) != 1 {
		t.Fatalf("loaded %+v %v", got, err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v: the file holds private keys", fi.Mode())
		}
		// A saved change keeps the mode an installed service needs.
		_ = os.Chmod(path, 0o640)
		if err := got.Save(path); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
			t.Errorf("mode after saving again: %v", fi.Mode())
		}
	}
	if err := got.Remove("nope"); err == nil {
		t.Error("removed a tunnel that does not exist")
	}
	if err := got.Remove("TWO"); err != nil || len(got.Tunnels) != 1 {
		t.Errorf("remove: %v, %d left", err, len(got.Tunnels))
	}
	// The tunnel.json from CMDdy can be used as the config itself.
	exported := filepath.Join(t.TempDir(), "tunnel.json")
	b, err := json.Marshal(TunnelFile{Version: FileVersion, TunnelEntry: two})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exported, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := LoadFile(exported); err != nil || f.Port != two.Port || len(f.Tunnels) != 1 || f.Tunnels[0].PrivateKey != two.PrivateKey {
		t.Errorf("tunnel.json as config: %+v %v", f, err)
	}
	// A WebSocket tunnel needs only the SSH keys.
	ws := TunnelEntry{Name: "ws", Config: Config{Transport: TransportWebSocket, Port: 8443, HostKey: one.HostKey, ClientKey: one.ClientKey}}
	g := File{Port: 8443, Tunnels: []TunnelEntry{one}}
	if g.Import(ws) || !g.Import(ws) || len(g.Tunnels) != 2 {
		t.Errorf("import a WebSocket tunnel: %+v", g.Tunnels)
	}
	if err := g.Save(exported); err != nil {
		t.Fatal(err)
	}
	if g, err = LoadFile(exported); err != nil || len(g.Tunnels) != 2 || !g.Tunnels[1].WebSocket() {
		t.Errorf("a config with a WebSocket tunnel: %+v %v", g, err)
	}
	if err := g.Remove(ws.PublicID()[:12]); err != nil || len(g.Tunnels) != 1 {
		t.Errorf("remove a WebSocket tunnel by key: %v", err)
	}
	for name, body := range map[string]string{
		"version": `{"version": 2, "port": 1}`, "port": `{"version": 1, "port": 0}`, "json": `{`,
		"keys":      `{"version": 1, "port": 5, "tunnels": [{"name": "x"}]}`,
		"transport": `{"version": 1, "port": 5, "transport": "pigeon", "private_key": "x"}`,
	} {
		p := filepath.Join(t.TempDir(), "bad.json")
		_ = os.WriteFile(p, []byte(body), 0o600)
		if _, err := LoadFile(p); err == nil {
			t.Errorf("%s: a broken config was accepted", name)
		}
		if _, err := LoadTunnel(p); err == nil || !strings.Contains(err.Error(), p) {
			t.Errorf("%s: LoadTunnel = %v", name, err)
		}
	}
}
