package caddyfile

import "testing"

func TestPatchAdminLine(t *testing.T) {
	t.Parallel()
	in := "# generated\n{\n\tadmin localhost:2019\n\temail a@b.c\n}\n\nexample.com {\n\tadmin foo\n}\n"
	out, changed := PatchAdminLine(in, "\tadmin unix//var/lib/cmddy/caddy/admin.sock")
	if !changed {
		t.Fatal("expected a change")
	}
	want := "# generated\n{\n\tadmin unix//var/lib/cmddy/caddy/admin.sock\n\temail a@b.c\n}\n\nexample.com {\n\tadmin foo\n}\n"
	if out != want {
		t.Fatalf("got %q", out)
	}
	if _, changed := PatchAdminLine(out, "\tadmin unix//var/lib/cmddy/caddy/admin.sock"); changed {
		t.Fatal("second patch must be a no-op")
	}
	if _, changed := PatchAdminLine(in, ""); changed {
		t.Fatal("empty line must not patch")
	}
	if _, changed := PatchAdminLine("http://x {\n\tadmin a\n}", "\tadmin b"); changed {
		t.Fatal("hand-written files without a global block header must not be patched")
	}
}

func TestAdminLineSocket(t *testing.T) {
	t.Parallel()
	g := &Generator{adminAPI: "unix//tmp/x/admin.sock"}
	if got := g.AdminLine(); got != "\tadmin unix//tmp/x/admin.sock" {
		t.Fatalf("got %q", got)
	}
	g.adminAPI = "http://localhost:2019"
	if got := g.AdminLine(); got != "\tadmin localhost:2019" {
		t.Fatalf("got %q", got)
	}
}
