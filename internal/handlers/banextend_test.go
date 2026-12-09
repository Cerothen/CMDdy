package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestExtendBan(t *testing.T) {
	h, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	post := func(body string) (int, models.Ban) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, wafReq(http.MethodPost, "/api/threat/bans", body, ck))
		var b models.Ban
		_ = json.Unmarshal(rec.Body.Bytes(), &b)
		return rec.Code, b
	}
	code, first := post(`{"ip":"203.0.113.9","duration":3600}`)
	if code != http.StatusCreated || first.ExpiresAt == nil {
		t.Fatalf("ban: %d %+v", code, first)
	}
	code, ext := post(`{"ip":"203.0.113.9","duration":600,"extend":true}`)
	if code != http.StatusOK || ext.ID != first.ID || ext.ExpiresAt == nil {
		t.Fatalf("extend: %d %+v", code, ext)
	}
	if d := ext.ExpiresAt.Sub(*first.ExpiresAt); d < 599*time.Second || d > 601*time.Second {
		t.Fatalf("extended by %v, want 10m", d)
	}
	list, _ := h.db.ActiveBans()
	if len(list) != 1 || list[0].ExpiresAt == nil || !list[0].ExpiresAt.Equal(ext.ExpiresAt.UTC()) && list[0].ExpiresAt.Sub(*ext.ExpiresAt).Abs() > time.Second {
		t.Fatalf("stored bans %+v", list)
	}
	// By id: only that ban changes, and 0 makes it permanent.
	code, other := post(`{"ip":"203.0.113.10","duration":3600}`)
	if code != http.StatusCreated {
		t.Fatalf("second ban: %d", code)
	}
	if code, b := post(fmt.Sprintf(`{"id":%d,"duration":0,"extend":true}`, other.ID)); code != http.StatusOK || b.ID != other.ID || b.ExpiresAt != nil {
		t.Fatalf("extend by id: %d %+v", code, b)
	}
	list, _ = h.db.ActiveBans()
	for _, b := range list {
		if b.ID == first.ID && b.ExpiresAt == nil {
			t.Fatalf("extend by id changed another ban: %+v", b)
		}
	}
	if code, _ := post(`{"id":999999,"duration":60,"extend":true}`); code != http.StatusNotFound {
		t.Fatalf("extend unknown id: %d", code)
	}
	// Extending an IP without a ban creates one.
	if code, b := post(`{"ip":"198.51.100.4","duration":60,"extend":true}`); code != http.StatusCreated || b.ID == first.ID {
		t.Fatalf("extend without ban: %d %+v", code, b)
	}
}
