package handlers

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

// Bulk export zips the selected chains; bulk delete moves every selected certificate out of storage.
func TestBulkCertificates(t *testing.T) {
	mux, c := round20Server(t)
	a := storeCert(t, mux, c, "a.example.com", "a.example.com")
	b := storeCert(t, mux, c, "b.example.com", "b.example.com")

	code, body := call20(t, mux, c, "POST", "/api/certs/bulk", `{"action":"export","ids":["`+a+`","`+b+`"]}`)
	if code != http.StatusOK {
		t.Fatalf("export: %d %s", code, body)
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil || len(zr.File) != 2 {
		t.Fatalf("zip: %v files=%d", err, len(zr.File))
	}
	if code, _ := call20(t, mux, c, "POST", "/api/certs/bulk", `{"action":"bogus","ids":["x"]}`); code != http.StatusBadRequest {
		t.Errorf("unknown action: %d", code)
	}
	if code, _ := call20(t, mux, c, "POST", "/api/certs/bulk", `{"action":"delete","ids":[]}`); code != http.StatusBadRequest {
		t.Errorf("empty selection: %d", code)
	}

	code, body = call20(t, mux, c, "POST", "/api/certs/bulk", `{"action":"delete","ids":["`+a+`","`+b+`","../../etc"]}`)
	if code != http.StatusOK {
		t.Fatalf("delete: %d %s", code, body)
	}
	var res struct {
		Done   int               `json:"done"`
		Failed map[string]string `json:"failed"`
	}
	_ = json.Unmarshal(body, &res)
	if res.Done != 2 || len(res.Failed) != 1 {
		t.Fatalf("delete result: %s", body)
	}
	if ids := certIDs(t, mux, c); ids[a] || ids[b] {
		t.Fatal("deleted certificates still listed")
	}
}
