package caddyfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/blocklist"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

// A URL rule reads the downloaded copy; a list not downloaded yet is skipped with a warning.
func TestAccessListURLRule(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	const got, missing = "https://lists.example/firehol_level1.netset", "https://lists.example/not-yet.txt"
	f := blocklist.FileFor(tmp, got)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte("# "+got+"\n203.0.113.0/24\n198.51.100.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	alID, err := db.CreateAccessList(&models.AccessList{Name: "Blocklists", DefaultAction: "allow", Rules: []models.AccessRule{
		{Action: "deny", Type: "url", Value: got, RefreshHours: 6},
		{Action: "deny", Type: "url", Value: missing},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateHost(&models.Host{Name: "web", Hostnames: "web.example.com", Type: "reverse_proxy", Enabled: true, Port443: true,
		DestHost: "127.0.0.1", DestPort: "80", AccessListID: &alID}); err != nil {
		t.Fatal(err)
	}
	gen := New(db, tmp)
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"remote_ip 203.0.113.0/24 198.51.100.7\n",
		"# WARNING: rule 2: 1 list URL(s) not downloaded yet",
		"# rule 2 skipped: its downloaded lists have no addresses yet",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	al, _ := db.GetAccessList(alID)
	if al.Rules[0].RefreshHours != 6 {
		t.Errorf("refresh hours not stored: %+v", al.Rules[0])
	}
	files := gen.AccessListFiles(al)
	if len(files) != 2 || files[0] != filepath.ToSlash(f) {
		t.Errorf("watched files: %v", files)
	}
	if bin := testcaddy.Path(testcaddy.Stock, "CADDY_STOCK_BIN"); bin != "" {
		if _, err := gen.Generate(); err != nil {
			t.Fatal(err)
		}
		res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
		if err != nil {
			t.Fatalf("caddy validate failed: %v\n%s", err, res)
		}
	}
}
