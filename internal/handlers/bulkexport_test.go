package handlers

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Bulk export as zip holds one <name>.host.json per host; names that collide get a suffix.
func TestBulkExportZip(t *testing.T) {
	mux, c := round20Server(t)
	var ids []int64
	for i, n := range []string{"Alpha", "Alpha", "Beta"} {
		_, b := call20(t, mux, c, "POST", "/api/hosts", fmt.Sprintf(`{"name":"%s","hostnames":"h%d.example.com","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"80"}`, n, i))
		var h models.Host
		_ = json.Unmarshal(b, &h)
		ids = append(ids, h.ID)
	}
	code, b := call20(t, mux, c, "POST", "/api/hosts/bulk", fmt.Sprintf(`{"ids":[%d,%d,%d],"action":"export_zip"}`, ids[0], ids[1], ids[2]))
	if code != http.StatusOK {
		t.Fatalf("export_zip: %d %s", code, b)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		rc, _ := f.Open()
		var m map[string]any
		if err := json.NewDecoder(rc).Decode(&m); err != nil || m["host"] == nil {
			t.Errorf("%s is not a host bundle: %v %v", f.Name, err, m)
		}
		_ = rc.Close()
	}
	sort.Strings(names)
	want := []string{"alpha-2.host.json", "alpha.host.json", "beta.host.json"}
	if fmt.Sprint(names) != fmt.Sprint(want) {
		t.Errorf("zip files = %v, want %v", names, want)
	}
	// The one-file export still works.
	if code, b := call20(t, mux, c, "POST", "/api/hosts/bulk", fmt.Sprintf(`{"ids":[%d],"action":"export"}`, ids[2])); code != http.StatusOK || !bytes.Contains(b, []byte(`"cmddy-hosts"`)) {
		t.Errorf("export: %d %s", code, b)
	}
}
