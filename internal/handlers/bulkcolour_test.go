package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// The bulk "color" action sets (or clears) the colour of every selected host.
func TestBulkColour(t *testing.T) {
	mux, c := round20Server(t)
	var ids []int64
	for _, n := range []string{"a", "b"} {
		_, b := call20(t, mux, c, "POST", "/api/hosts", fmt.Sprintf(`{"name":"%s","hostnames":"%s.example.com","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"80"}`, n, n))
		var h models.Host
		_ = json.Unmarshal(b, &h)
		ids = append(ids, h.ID)
	}
	code, b := call20(t, mux, c, "POST", "/api/hosts/bulk", fmt.Sprintf(`{"ids":[%d,%d],"action":"color","color":"10b981"}`, ids[0], ids[1]))
	if code != http.StatusOK || !strings.Contains(string(b), `"changed":2`) {
		t.Fatalf("color: %d %s", code, b)
	}
	for _, id := range ids {
		_, hb := call20(t, mux, c, "GET", fmt.Sprintf("/api/hosts/%d", id), "")
		if !strings.Contains(string(hb), `"color":"#10b981"`) {
			t.Errorf("host %d: %s", id, hb)
		}
	}
	if code, _ := call20(t, mux, c, "POST", "/api/hosts/bulk", fmt.Sprintf(`{"ids":[%d],"action":"color","color":"red }"}`, ids[0])); code != http.StatusBadRequest {
		t.Errorf("bad colour accepted: %d", code)
	}
	call20(t, mux, c, "POST", "/api/hosts/bulk", fmt.Sprintf(`{"ids":[%d],"action":"color","color":""}`, ids[0]))
	_, hb := call20(t, mux, c, "GET", fmt.Sprintf("/api/hosts/%d", ids[0]), "")
	if !strings.Contains(string(hb), `"color":""`) {
		t.Errorf("colour not cleared: %s", hb)
	}
}
