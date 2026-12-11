package caddyfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
)

func protectGen(t *testing.T, adminAPI string) (*Generator, string) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return New(db, tmp, adminAPI), tmp
}

// Security: a site folder may not publish the data folder (database, secret.key,
// certificate keys), whether it is that folder, inside it, a parent of it, relative
// (Caddy runs inside it) or reaches it through a symlink.
func TestCheckSiteFolderProtectsDataDir(t *testing.T) {
	t.Parallel()
	g, data := protectGen(t, "http://localhost:2019")
	outside := t.TempDir()
	link := filepath.Join(outside, "link")
	if err := os.Symlink(data, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	bad := []string{"", "  ", ".", "..", "caddy", "data/caddy", data, filepath.Join(data, "caddy"),
		filepath.Dir(data), "/", link, filepath.Join(link, "caddy"), outside + "/../" + filepath.Base(data), "/{host}"}
	for _, p := range bad {
		if err := g.CheckSiteFolder(p); err == nil {
			t.Errorf("site folder %q accepted", p)
		}
	}
	for _, p := range []string{filepath.Join(outside, "www"), "/srv/www/{host}", "C:/Sites/www"} {
		if err := g.CheckSiteFolder(p); err != nil {
			t.Errorf("site folder %q refused: %v", p, err)
		}
	}
}

// Security: upstreams can't be Caddy's admin API, on TCP or on its Unix socket.
func TestCheckUpstreamRefusesAdminAPI(t *testing.T) {
	t.Parallel()
	g, _ := protectGen(t, "http://localhost:2019")
	for _, c := range [][2]string{{"localhost", "2019"}, {"127.0.0.1:2019", ""}, {"[::1]:2019", ""}, {"0.0.0.0", "2019"}, {"http://localhost:2019", ""}} {
		if err := g.CheckUpstream(c[0], c[1]); err == nil {
			t.Errorf("upstream %v accepted", c)
		}
	}
	for _, c := range [][2]string{{"localhost", "3000"}, {"10.0.0.5", "2019"}, {"app.lan:8080", ""}} {
		if err := g.CheckUpstream(c[0], c[1]); err != nil {
			t.Errorf("upstream %v refused: %v", c, err)
		}
	}
	gs, data := protectGen(t, "unix//"+filepath.ToSlash(filepath.Join(t.TempDir(), "x", "admin.sock")))
	sock := filepath.ToSlash(filepath.Join(data, "caddy", "admin.sock"))
	for _, u := range []string{"unix/" + sock, "unix//" + sock, "unix+h2c/" + sock, "unix/admin.sock", "unix/" + strings.TrimPrefix(gs.adminAPI, "unix//")} {
		if err := gs.CheckUpstream(u, ""); err == nil {
			t.Errorf("socket upstream %q accepted", u)
		}
	}
	if err := gs.CheckUpstream("unix//run/php/php-fpm.sock", ""); err != nil {
		t.Errorf("unrelated socket refused: %v", err)
	}
}

// Security: custom code can't serve, read ({file.*}) or proxy into protected places.
func TestCheckCodeRefs(t *testing.T) {
	t.Parallel()
	g, data := protectGen(t, "http://localhost:2019")
	d := filepath.ToSlash(data)
	bad := []string{
		"root * " + d, "file_server {\n\troot " + d + "/caddy\n}", "root * " + filepath.ToSlash(filepath.Dir(data)),
		`header X-Leak {file.` + d + `/secret.key}`, `respond "{file.../secret.key}"`, `respond "{file.secret.key}"`,
		"reverse_proxy localhost:2019", "reverse_proxy unix/" + d + "/caddy/admin.sock",
		`respond "{{include \"` + d + `/test.db\"}}"`,
	}
	for _, c := range bad {
		if err := g.CheckCodeRefs(c); err == nil {
			t.Errorf("custom code accepted:\n%s", c)
		}
	}
	for _, c := range []string{"", "respond \"ok\"", "root * /srv/www\nfile_server", "reverse_proxy localhost:3000", "root * " + d + "2", `header X-Ver {file./etc/hostname}`} {
		if err := g.CheckCodeRefs(c); err != nil {
			t.Errorf("custom code refused: %q: %v", c, err)
		}
	}
}

// Security: a static host saved before the check (no folder, browse on) must not make
// Caddy list its working folder, which holds the certificate keys.
func TestStaticSiteWithoutFolderNotServed(t *testing.T) {
	t.Parallel()
	g, data := protectGen(t, "http://localhost:2019")
	for _, root := range []string{"", "..", data} {
		var b strings.Builder
		g.writeStaticSite(&b, root, true, "\t")
		if out := b.String(); strings.Contains(out, "file_server") || !strings.Contains(out, "403") {
			t.Errorf("root %q: %s", root, out)
		}
	}
	var b strings.Builder
	g.writeStaticSite(&b, "/srv/www", true, "\t")
	if out := b.String(); !strings.Contains(out, "root * /srv/www") || !strings.Contains(out, "file_server browse") {
		t.Errorf("normal site: %s", out)
	}
}
