package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/sysinfo"
)

// Caddy's memory limit is stored normalized (MB or percent), refused when malformed and
// becomes GOMEMLIMIT in whole MiB.
func TestCaddyMemLimitSetting(t *testing.T) {
	h, mux := routeTestServer(t)
	c := login(t, mux, "superadmin", "secret123")
	put := func(body string) (int, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, wafReq(http.MethodPut, "/api/settings", body, c))
		return rec.Code, rec.Body.String()
	}
	if code, b := put(`{"caddy_mem_limit":" 512 mb"}`); code != http.StatusOK || !strings.Contains(b, `"caddy_mem_limit":"512MB"`) {
		t.Fatalf("512 mb: %d %s", code, b)
	}
	if got := h.CaddyMemLimit(); got != "512MiB" {
		t.Errorf("GOMEMLIMIT = %q, want 512MiB", got)
	}
	for _, bad := range []string{"150%", "1.5GB", "lots"} {
		if code, _ := put(`{"caddy_mem_limit":"` + bad + `"}`); code != http.StatusBadRequest {
			t.Errorf("%q accepted: %d", bad, code)
		}
	}
	if code, b := put(`{"caddy_mem_limit":"25%"}`); code != http.StatusOK || !strings.Contains(b, `"caddy_mem_limit":"25%"`) {
		t.Fatalf("25%%: %d %s", code, b)
	}
	if total, ok := sysinfo.TotalMemory(); ok {
		if want := fmt.Sprintf("%dMiB", total/(1<<20)*25/100); h.CaddyMemLimit() != want {
			t.Errorf("GOMEMLIMIT = %q, want %s", h.CaddyMemLimit(), want)
		}
	}
	if code, _ := put(`{"caddy_mem_limit":""}`); code != http.StatusOK || h.CaddyMemLimit() != "" {
		t.Errorf("blank limit: %d %q", code, h.CaddyMemLimit())
	}
}
