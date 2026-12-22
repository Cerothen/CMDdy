package handlers

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/portagent"
)

func TestSiteHostnames(t *testing.T) {
	got := siteHostnames([]models.Host{
		{Enabled: true, Hostnames: "B.example.com, https://a.example.com:8443, *.wild.test"},
		{Enabled: true, Type: "l4", Hostnames: "mail.example.com b.example.com"},
		{Enabled: true, Hostnames: "b\u00fccher.example, *, {env.HOST}"},
		{Enabled: false, Hostnames: "off.example.com"},
	})
	want := []string{"*.wild.test", "a.example.com", "b.example.com", "mail.example.com", "xn--bcher-kva.example"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("siteHostnames = %q, want %q", got, want)
	}
}

// A shared agent has no build: CMDdy exports the tunnel.json its server imports.
func TestSharedAgentExport(t *testing.T) {
	h, mux, c := handlerServer(t)
	if _, ok := h.db.GetWGInterface(); !ok {
		if err := h.createWGInterface(models.DefaultWGSubnet); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := call20(t, mux, c, "POST", "/api/settings/tunnel/agents", `{"host":"vps.example.com","udp_port":51820,"kind":"other"}`); code != http.StatusBadRequest {
		t.Errorf("unknown agent type: %d", code)
	}
	for _, bad := range []string{`"transport":"pigeon"`, `"transport":"websocket","ws_path":"no-slash"`, `"transport":"websocket","ws_path":"/a b"`, `"transport":"websocket","ws_path":"//other.host/"`} {
		if code, _ := call20(t, mux, c, "POST", "/api/settings/tunnel/agents", `{"host":"vps.example.com","udp_port":443,"kind":"shared",`+bad+`}`); code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, code)
		}
	}
	code, b := call20(t, mux, c, "POST", "/api/settings/tunnel/agents", `{"name":"VPS","host":"vps.example.com","udp_port":51820,"kind":"shared","catch_all":true}`)
	var wg wgResponse
	if code != http.StatusOK || json.Unmarshal(b, &wg) != nil || len(wg.Agents) != 1 {
		t.Fatalf("create: %d %s", code, b)
	}
	a := wg.Agents[0]
	if !a.Shared() || !a.CatchAll || a.OSArch != "" || a.Building || a.ServerKey != "" {
		t.Errorf("created %+v", a)
	}
	base := "/api/settings/tunnel/agents/" + strconv.FormatInt(a.ID, 10)
	if code, _ := call20(t, mux, c, "POST", base+"/build", "{}"); code != http.StatusBadRequest {
		t.Errorf("a shared agent was built: %d", code)
	}
	code, b = call20(t, mux, c, "GET", base+"/config", "")
	var f portagent.TunnelFile
	if code != http.StatusOK || json.Unmarshal(b, &f) != nil {
		t.Fatalf("export: %d %s", code, b)
	}
	iface, _ := h.db.GetWGInterface()
	pub, err := portagent.WGPublicKey(f.PrivateKey)
	if err != nil || pub != a.PublicKey || f.PeerKey != iface.PublicKey || f.PeerIP != iface.Address || f.Port != 51820 || f.Version != portagent.FileVersion || f.Name == "" {
		t.Errorf("tunnel.json does not match the agent: %v", err)
	}
	if got, _ := h.db.GetWGAgent(a.ID); got.ServerKey != iface.PublicKey {
		t.Error("the export was not recorded")
	}
	// Saving without catch_all keeps it.
	if code, _ = call20(t, mux, c, "PUT", base, `{"enabled":false}`); code != http.StatusOK {
		t.Fatalf("update: %d", code)
	}
	if got, _ := h.db.GetWGAgent(a.ID); got.Enabled || !got.CatchAll {
		t.Errorf("after the update: %+v", got)
	}
	if code, _ = call20(t, mux, c, "GET", "/api/settings/tunnel/shared-agent/plan9-mips/download", ""); code != http.StatusBadRequest {
		t.Errorf("unknown platform: %d", code)
	}
	if code, _ = call20(t, mux, c, "GET", "/api/settings/tunnel/shared-agent/linux-amd64/download", ""); code != http.StatusNotFound {
		t.Errorf("download before the build: %d", code)
	}
}

// A WebSocket agent's config holds only the SSH keys, and a new WireGuard interface
// doesn't make it out of sync.
func TestWebSocketAgentAPI(t *testing.T) {
	h, mux, c := handlerServer(t)
	if _, ok := h.db.GetWGInterface(); !ok {
		if err := h.createWGInterface(models.DefaultWGSubnet); err != nil {
			t.Fatal(err)
		}
	}
	code, b := call20(t, mux, c, "POST", "/api/settings/tunnel/agents", `{"host":"vps.example.com","udp_port":443,"kind":"shared","transport":"websocket","ws_path":"/tunnel"}`)
	var wg wgResponse
	if code != http.StatusOK || json.Unmarshal(b, &wg) != nil || len(wg.Agents) != 1 || !wg.Agents[0].WebSocket() || wg.Agents[0].WSPath != "/tunnel" {
		t.Fatalf("create: %d %s", code, b)
	}
	base := "/api/settings/tunnel/agents/" + strconv.FormatInt(wg.Agents[0].ID, 10)
	code, b = call20(t, mux, c, "GET", base+"/config", "")
	var f portagent.TunnelFile
	if code != http.StatusOK || json.Unmarshal(b, &f) != nil || !f.WebSocket() || f.PrivateKey != "" || f.HostKey == "" || f.ClientKey == "" {
		t.Fatalf("export: %d", code)
	}
	if err := h.createWGInterface(models.DefaultWGSubnet); err != nil {
		t.Fatal(err)
	}
	// Nothing to reconnect while the tunnel is off.
	if code, _ = call20(t, mux, c, "POST", base+"/reconnect", ""); code != http.StatusConflict {
		t.Errorf("reconnect while off: %d", code)
	}
	if code, _ = call20(t, mux, c, "POST", "/api/settings/tunnel/agents/999/reconnect", ""); code != http.StatusNotFound {
		t.Errorf("reconnect an unknown agent: %d", code)
	}
	// Saving other fields keeps the connection type and path.
	code, b = call20(t, mux, c, "PUT", base, `{"name":"Edge"}`)
	if code != http.StatusOK || json.Unmarshal(b, &wg) != nil {
		t.Fatalf("update: %d %s", code, b)
	}
	if a := wg.Agents[0]; a.OutOfSync || !a.WebSocket() || a.WSPath != "/tunnel" || a.Name != "Edge" || a.BuiltAt.IsZero() {
		t.Errorf("after the update: %+v", a)
	}
}
