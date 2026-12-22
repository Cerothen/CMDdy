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
