package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Import problems go to the host's import notes, not its own notes.
func TestImportNotesKeptApart(t *testing.T) {
	mux, c := round20Server(t)
	npm := `{"proxy_hosts":[{"domain_names":["in.example.com"],"forward_scheme":"http","forward_host":"10.0.0.3","forward_port":80,"certificate_id":0,"enabled":0,
	"advanced_config":"client_max_body_size 50m;"}]}`
	body, _ := json.Marshal(map[string]any{"kind": "npm", "content": npm, "selected": []int{0}})
	code, b := call20(t, mux, c, "POST", "/api/import/apply", string(body))
	if code != http.StatusOK {
		t.Fatalf("apply: %d %s", code, b)
	}
	var r struct{ Created []struct{ ID int64 } }
	_ = json.Unmarshal(b, &r)
	if len(r.Created) != 1 {
		t.Fatalf("created: %s", b)
	}
	_, hb := call20(t, mux, c, "GET", fmt.Sprintf("/api/hosts/%d", r.Created[0].ID), "")
	var h models.Host
	_ = json.Unmarshal(hb, &h)
	if h.Notes != "" {
		t.Errorf("own notes should stay empty: %q", h.Notes)
	}
	if !strings.Contains(h.ImportNotes, "Imported from") || !strings.Contains(h.ImportNotes, "client_max_body_size") {
		t.Errorf("import notes: %q", h.ImportNotes)
	}
}
