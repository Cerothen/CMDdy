package caddyfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/testcaddy"
)

func TestExpandSnippets(t *testing.T) {
	src := "# Basic auth group: Team\n(basicauth_team_1) {\n\tbob $2a$hash\n}\n\n" +
		"(cmddy_page_503) {\n\troot * {args[0]}\n\theader Retry-After \"{args[2]}\"\n\trewrite * /{args[1]}\n}\n\n" +
		"(cmddy_down_page) {\n\t{args[0]} file {\n\t\troot {args[1]}\n\t}\n\thandle {args[0]} {\n\t\timport cmddy_page_503 {args[1]} {args[2]} 30\n\t}\n}\n\n" +
		"(cmddy_fail2ban_wl) {\n\t{args[0]} {\n\t\tfail2ban {args[1]}\n\t\tnot remote_ip {args[2:]}\n\t}\n\tabort {args[0]}\n}\n\n" +
		"(custom) {\n\trespond hi\n}\n\n" +
		"a.example.com {\n" +
		"\timport cmddy_fail2ban_wl @cmddy_fail2ban \"C:/ban files/host-1.ips\" private_ranges 10.0.0.0/8\n" +
		"\timport cmddy_down_page @down /pages page.html\n" +
		"\tbasic_auth {\n\t\timport basicauth_team_1\n\t}\n" +
		"\timport custom\n" +
		"}\n"
	want := "(custom) {\n\trespond hi\n}\n\n" +
		"a.example.com {\n" +
		"\t@cmddy_fail2ban {\n\t\tfail2ban \"C:/ban files/host-1.ips\"\n\t\tnot remote_ip private_ranges 10.0.0.0/8\n\t}\n\tabort @cmddy_fail2ban\n" +
		"\t@down file {\n\t\troot /pages\n\t}\n\thandle @down {\n\t\troot * /pages\n\t\theader Retry-After \"30\"\n\t\trewrite * /page.html\n\t}\n" +
		"\tbasic_auth {\n\t\tbob $2a$hash\n\t}\n" +
		"\timport custom\n" +
		"}\n"
	if got := ExpandSnippets(src); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// The expanded Caddyfile is the same configuration: Caddy adapts both to the same JSON.
func TestExpandedCaddyfileSameConfig(t *testing.T) {
	t.Parallel()
	bin := testcaddy.Require(t, testcaddy.Full, "CADDY_FULL_BIN")
	gen, _ := redirectScenario(t)
	for _, h := range mustHosts(t, gen) {
		h.GeoIPMode = "none" // validating GeoIP would need the country database
		if err := gen.db.UpdateHost(&h); err != nil {
			t.Fatal(err)
		}
	}
	out, err := gen.Render()
	if err != nil {
		t.Fatal(err)
	}
	flat := ExpandSnippets(out)
	if strings.Contains(flat, "import cmddy_") || strings.Contains(flat, "(cmddy_") || !strings.Contains(out, "import cmddy_fail2ban") {
		t.Fatalf("snippets left or none to expand:\n%s", flat)
	}
	// The same path both times: file_server hides the Caddyfile it was loaded from.
	p := filepath.Join(t.TempDir(), "Caddyfile")
	adapt := func(text string) string {
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := exec.Command(bin, "adapt", "--config", p, "--adapter", "caddyfile").Output()
		if err != nil {
			t.Fatalf("caddy rejects it: %v\n%s", err, text)
		}
		return string(res)
	}
	if a, b := adapt(out), adapt(flat); a != b {
		t.Errorf("expanded Caddyfile adapts differently:\n%s\n---\n%s", a, b)
	}
}
