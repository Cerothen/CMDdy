package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestImportCreatesAccessListAndGroup(t *testing.T) {
	mux, c := round20Server(t)
	npm := `{"proxy_hosts":[{"domain_names":["imp.example.com"],"forward_scheme":"http","forward_host":"10.0.0.2","forward_port":80,"certificate_id":0,"enabled":1,"access_list_id":4}],
	"access_lists":[{"id":4,"name":"Office","clients":[{"address":"192.168.1.0/24","directive":"allow"}],"items":[{"username":"amy","password":"pw1"}]}]}`
	body, _ := json.Marshal(map[string]any{"kind": "npm", "content": npm, "selected": []int{0}})
	code, b := call20(t, mux, c, "POST", "/api/import/preview", string(body))
	if code != http.StatusOK || strings.Contains(string(b), "pw1") {
		t.Fatalf("preview: %d %s", code, b)
	}
	code, b = call20(t, mux, c, "POST", "/api/import/apply", string(body))
	if code != http.StatusOK || !strings.Contains(string(b), `"created":[{`) {
		t.Fatalf("apply: %d %s", code, b)
	}
	var r struct{ Created []struct{ ID int64 } }
	_ = json.Unmarshal(b, &r)
	_, hb := call20(t, mux, c, "GET", fmt.Sprintf("/api/hosts/%d", r.Created[0].ID), "")
	var h models.Host
	_ = json.Unmarshal(hb, &h)
	if h.AccessListID == nil || h.BasicAuthGroupID == nil {
		t.Fatalf("refs not set: %s", hb)
	}
	// A second import reuses the list and group by name.
	npm2 := strings.ReplaceAll(npm, "imp.example.com", "imp2.example.com")
	body, _ = json.Marshal(map[string]any{"kind": "npm", "content": npm2, "selected": []int{0}})
	call20(t, mux, c, "POST", "/api/import/apply", string(body))
	_, lb := call20(t, mux, c, "GET", "/api/access-lists", "")
	if strings.Count(string(lb), `"NPM: Office"`) != 1 {
		t.Errorf("access lists: %s", lb)
	}
}
