package caddy

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func waitHTTP(url, want string) bool {
	for i := 0; i < 50; i++ {
		if resp, err := http.Get(url); err == nil {
			b := make([]byte, 64)
			n, _ := resp.Body.Read(b)
			resp.Body.Close()
			if strings.Contains(string(b[:n]), want) {
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// The supervisor starts Caddy from a bootstrap Caddyfile, loads the configuration from
// its source through the admin API, validates, reloads and stops a real Caddy.
func TestSupervisorLifecycle(t *testing.T) {
	bin := testcaddy.Require(t, testcaddy.Stock, "CADDY_STOCK_BIN")
	dir := t.TempDir()
	admin, web := freePort(t), freePort(t)
	adminURL := fmt.Sprintf("http://127.0.0.1:%d", admin)
	conf := func(body string) string {
		return fmt.Sprintf("{\n\tadmin 127.0.0.1:%d\n\tauto_https off\n\tstorage file_system %s\n}\n:%d {\n\trespond %q\n}\n", admin, filepath.Join(dir, "storage"), web, body)
	}
	s := NewSupervisor(bin, adminURL, dir, nil)
	current := conf("one")
	s.SetConfigSource(func() (string, error) { return current, nil })
	if err := s.Start(); err == nil {
		t.Fatal("started without a bootstrap Caddyfile")
	}
	if err := s.ReloadContent(conf("x")); err == nil {
		t.Fatal("reloaded while stopped")
	}
	boot := fmt.Sprintf("{\n\tadmin 127.0.0.1:%d\n\tpersist_config off\n}\n", admin)
	if err := os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte(boot), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := s.Validate(conf("ok")); err != nil {
		t.Fatalf("valid config rejected: %v %s", err, out)
	}
	if _, err := s.Validate(":80 {\n\tbogus_directive_xyz\n}\n"); err == nil {
		t.Fatal("invalid config accepted")
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	web1 := fmt.Sprintf("http://127.0.0.1:%d/", web)
	if !waitHTTP(web1, "one") {
		t.Fatalf("caddy not serving; logs: %+v", s.GetLogs(20))
	}
	if err := s.Start(); err == nil {
		t.Fatal("second start allowed")
	}
	if !s.Status().Running || s.ProcessInfo().PID == 0 {
		t.Fatalf("status %+v", s.Status())
	}
	if err := s.ReloadContent(conf("two")); err != nil {
		t.Fatal(err)
	}
	if !waitHTTP(web1, "two") {
		t.Fatal("reload not applied")
	}
	if err := s.ReloadContent("not a { valid"); err == nil {
		t.Fatal("broken config loaded")
	}
	if !waitHTTP(web1, "two") {
		t.Fatal("a failed reload took the site down")
	}
	current = conf("three")
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if !waitHTTP(web1, "three") {
		t.Fatal("reload from the source not applied")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "Caddyfile")); string(b) != boot {
		t.Fatal("the configuration was written to disk")
	}
	if len(s.GetLogs(100)) == 0 {
		t.Error("no logs captured")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if s.Status().Running {
		t.Fatal("still running after stop")
	}
}
