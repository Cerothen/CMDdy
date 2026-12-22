package database

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// v24: forwards move from the sealed settings blob into tunnel_forwards.
func TestPortTunnelMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pt23.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	old := models.DefaultTunnelSettings()
	old.Host = "vps.example.com"
	old.Forwards = []models.TunnelForward{{RemoteBind: "0.0.0.0", RemotePort: 8443, LocalPort: 443, Note: "alt"}}
	sealed, err := db.sealJSON(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE tunnel_forward_agents`, `DROP TABLE tunnel_forwards`, `DROP TABLE wg_agents`, `DROP TABLE wg_interface`, `PRAGMA user_version = 23`} {
		if _, err := db.conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.conn.Exec(`UPDATE global_settings SET tunnel_settings = ? WHERE id = 1`, sealed); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := db.GetTunnelSettings()
	if s.Host != "vps.example.com" || len(s.Forwards) != 1 || s.Forwards[0].RemotePort != 8443 || s.Forwards[0].Protocol != "tcp" || s.Forwards[0].Note != "alt" {
		t.Fatalf("settings after migration: %+v", s)
	}
	var raw string
	_ = db.conn.QueryRow(`SELECT tunnel_settings FROM global_settings WHERE id = 1`).Scan(&raw)
	plain, _ := db.open(raw)
	if strings.Contains(plain, "8443") {
		t.Error("forwards still in the settings blob")
	}
}

func TestPortTunnelFreshDefaults(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if s := db.GetTunnelSettings(); len(s.Forwards) != 2 || s.Forwards[0].RemotePort != 80 || s.Forwards[1].RemotePort != 443 {
		t.Fatalf("a new install forwards HTTP and HTTPS: %+v", s.Forwards)
	}
}

func TestHostAddr(t *testing.T) {
	for n, want := range map[int]string{1: "172.27.232.1", 2: "172.27.232.2", 254: "172.27.232.254"} {
		if a, err := HostAddr("172.27.232.0/24", n); err != nil || a.String() != want {
			t.Errorf("HostAddr(%d) = %v %v, want %s", n, a, err, want)
		}
	}
	if _, err := HostAddr("172.27.232.0/24", 255); err == nil {
		t.Error("the broadcast address was handed out")
	}
	if _, err := HostAddr("172.27.232.0/30", 3); err == nil {
		t.Error("a /30 has only two hosts")
	}
}

func TestWGAgents(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "wg.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateWGAgent(models.WGAgent{Host: "a"}); err == nil {
		t.Fatal("an agent was created without an interface")
	}
	if err := db.SaveWGInterface(models.WGInterface{PrivateKey: "priv-secret", PublicKey: "pub1", Subnet: "10.9.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	w, ok := db.GetWGInterface()
	if !ok || w.PrivateKey != "priv-secret" || w.Address != "10.9.0.1" {
		t.Fatalf("interface %+v %v", w, ok)
	}
	var raw string
	_ = db.conn.QueryRow(`SELECT private_key FROM wg_interface`).Scan(&raw)
	if strings.Contains(raw, "priv-secret") {
		t.Error("the interface key is stored in plain text")
	}
	mk := func(host string) models.WGAgent {
		a, err := db.CreateWGAgent(models.WGAgent{Host: host, OSArch: "linux-amd64", UDPPort: 51820, Enabled: true, PrivateKey: "k-" + host, PublicKey: "p-" + host, SSHHostKey: "h", SSHClientKey: "c"})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a1, a2 := mk("one"), mk("two")
	if a1.TunnelIP != "10.9.0.2" || a2.TunnelIP != "10.9.0.3" {
		t.Fatalf("tunnel IPs %s %s", a1.TunnelIP, a2.TunnelIP)
	}
	got, err := db.GetWGAgent(a1.ID)
	if err != nil || got.PrivateKey != "k-one" || got.SSHHostKey != "h" {
		t.Fatalf("agent %+v %v", got, err)
	}
	if err := db.SetWGAgentBuilt(a1.ID, "pub1", "v1", got.CreatedAt); err != nil {
		t.Fatal(err)
	}
	if got, _ = db.GetWGAgent(a1.ID); got.OutOfSync("pub1") || !got.OutOfSync("pub2") {
		t.Errorf("out-of-sync check: %+v", got)
	}

	// Forwards keep their agents; deleting an agent drops it from them.
	s := db.GetTunnelSettings()
	s.Forwards = []models.TunnelForward{{Protocol: "udp", RemoteBind: "0.0.0.0", RemotePort: 443, LocalPort: 443, Agents: []int64{a1.ID, a2.ID, 9999}}}
	if err := db.SaveTunnelSettingsQuiet(s); err != nil {
		t.Fatal(err)
	}
	if f := db.GetTunnelSettings().Forwards; len(f) != 1 || len(f[0].Agents) != 2 || f[0].Protocol != "udp" {
		t.Fatalf("forwards %+v", f)
	}
	if err := db.DeleteWGAgent(a2.ID); err != nil {
		t.Fatal(err)
	}
	if f := db.GetTunnelSettings().Forwards; len(f[0].Agents) != 1 || f[0].Agents[0] != a1.ID {
		t.Fatalf("forward agents after delete %+v", f[0].Agents)
	}

	// Regenerating in a new subnet renumbers the agents.
	if err := db.SaveWGInterface(models.WGInterface{PrivateKey: "p2", PublicKey: "pub2", Subnet: "10.10.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if got, _ = db.GetWGAgent(a1.ID); got.TunnelIP != "10.10.0.2" || !got.OutOfSync("pub2") {
		t.Errorf("after regenerate: %+v", got)
	}
	if err := db.DeleteWGAgent(a2.ID); err != ErrNotFound {
		t.Errorf("deleting a missing agent: %v", err)
	}
}

// Shared agents (v25): existing agents stay dedicated, and Caddy's option for shared ones
// follows the enabled agents and the tunnel type.
func TestSharedAgents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveWGInterface(models.WGInterface{PrivateKey: "p", PublicKey: "pub", Subnet: "10.9.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	old, err := db.CreateWGAgent(models.WGAgent{Host: "old", OSArch: "linux-amd64", UDPPort: 51820, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE wg_agents DROP COLUMN kind`, `ALTER TABLE wg_agents DROP COLUMN catch_all`, `ALTER TABLE wg_agents DROP COLUMN transport`, `ALTER TABLE wg_agents DROP COLUMN ws_path`, `PRAGMA user_version = 24`} {
		if _, err := db.conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if a, err := db.GetWGAgent(old.ID); err != nil || a.Shared() || a.Kind != models.AgentDedicated || a.CatchAll || a.Transport != models.AgentWireGuard {
		t.Fatalf("agent after the upgrade: %+v %v", a, err)
	}
	a, err := db.CreateWGAgent(models.WGAgent{Host: "vps", Kind: models.AgentShared, CatchAll: true, UDPPort: 51820, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetWGAgent(a.ID); err != nil || !got.Shared() || !got.CatchAll {
		t.Fatalf("shared agent: %+v %v", got, err)
	}
	if db.SharedAgentInUse() {
		t.Error("in use while the tunnel is off")
	}
	s := db.GetTunnelSettings()
	s.Enabled, s.Client = true, models.TunnelWGAgent
	if err := db.SaveTunnelSettingsQuiet(s); err != nil {
		t.Fatal(err)
	}
	if !db.SharedAgentInUse() {
		t.Error("an enabled shared agent is not reported")
	}
	if err := db.UpdateWGAgent(a.ID, "", "vps", 51820, "", false, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetWGAgent(a.ID); got.CatchAll || db.SharedAgentInUse() {
		t.Errorf("after disabling: %+v", got)
	}
}
