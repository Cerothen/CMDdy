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

// A list with downloaded or file rules is written once and shared by its hosts: as a named
// route, or as a snippet when Caddy has no invoke handler. Other lists stay in the host.
func TestAccessListShared(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	const url = "https://lists.example/bad.txt"
	f := blocklist.FileFor(tmp, url)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte("203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	list := func(r models.AccessRule) int64 {
		id, err := db.CreateAccessList(&models.AccessList{Name: r.Type, DefaultAction: "allow", DenyAction: "403", Rules: []models.AccessRule{r}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	big := list(models.AccessRule{Action: "deny", Type: "url", Value: url})
	small := list(models.AccessRule{Action: "deny", Type: "ip", Value: "198.51.100.7"})
	for name, id := range map[string]int64{"a": big, "b": big, "c": small} {
		if _, err := db.CreateHost(&models.Host{Name: name, Hostnames: name + ".example.com", Type: "reverse_proxy", Enabled: true, Port443: true,
			DestHost: "127.0.0.1", DestPort: "80", AccessListID: &id}); err != nil {
			t.Fatal(err)
		}
	}
	name := accessListRoute(big)
	gen := New(db, tmp)
	for _, tc := range []struct {
		named    bool
		def, use string
	}{
		{true, "&(" + name + ") {\n\troute {\n", "invoke " + name + "\n"},
		{false, "\n(" + name + ") {\n", "import " + name + "\n"},
	} {
		gen.SetFeatures(func() (Features, bool) { return Features{NamedRoutes: tc.named}, true })
		out, err := gen.Render()
		if err != nil {
			t.Fatal(err)
		}
		for text, want := range map[string]int{tc.def: 1, tc.use: 2, "remote_ip 203.0.113.0/24\n": 1, "remote_ip 198.51.100.7\n": 1, accessListRoute(small): 0} {
			if n := strings.Count(out, text); n != want {
				t.Errorf("named routes %v: %q appears %d times, want %d in:\n%s", tc.named, text, n, want, out)
			}
		}
		flat := ExpandSnippets(out)
		if strings.Contains(flat, name) || strings.Count(flat, "remote_ip 203.0.113.0/24\n") != 2 {
			t.Errorf("named routes %v: not written out in place:\n%s", tc.named, flat)
		}
		if bin := testcaddy.Path(testcaddy.Stock, "CADDY_STOCK_BIN"); bin != "" {
			res, err := exec.Command(bin, "adapt", "--config", renderedFile(t, gen), "--adapter", "caddyfile", "--validate").CombinedOutput()
			if err != nil {
				t.Errorf("named routes %v: caddy validate failed: %v\n%s", tc.named, err, res)
			}
		}
	}
}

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
