package caddyfile

import (
	"os"
	"strings"
	"testing"
)

func TestCheckSnippetCannotSplitHost(t *testing.T) {
	bad := []string{
		// Just before the host's last }: close it and reopen it (same or another address).
		"}\napp.example.com {",
		"}\napp.example.com {\n\trespond hi",
		"respond 200\n}\nhttp://other.example.com {\n\trespond 1\n",
		"} {",
		"handle {\n}\n}\n:9999 {",
		// Imported files are spliced in as tokens.
		"import /opt/cmddy/data/team.basicauth",
		"import ../evil",
		"import *.conf",
		"import \"x.caddy\"",
	}
	for _, s := range bad {
		if err := CheckSnippet(s); err == nil {
			t.Errorf("CheckSnippet(%q) accepted text that can break out of the host", s)
		}
	}
	for _, s := range []string{"import basicauth_team_2", "import cmddy_common", "header X-Env {env.HOME}"} {
		if err := CheckSnippet(s); err != nil {
			t.Errorf("CheckSnippet(%q) = %v, want ok", s, err)
		}
	}
	os.Setenv("CC_TEST_SAFE", "example.com")
	os.Setenv("CC_TEST_EVIL", "x\n}\nevil.com {")
	defer os.Unsetenv("CC_TEST_SAFE")
	defer os.Unsetenv("CC_TEST_EVIL")
	if err := CheckSnippet("header X-A {$CC_TEST_SAFE}"); err != nil {
		t.Errorf("safe env placeholder refused: %v", err)
	}
	if err := CheckSnippet("header X-A {$CC_TEST_EVIL}"); err == nil {
		t.Error("env placeholder whose value has braces accepted")
	}
}

func TestSiteHeadersDetectSplit(t *testing.T) {
	base := "app.example.com {\n\treverse_proxy 127.0.0.1:80\n}\nhttp://app.example.com {\n\tredir https://{host}{uri}\n}\n"
	same := "app.example.com {\n\t# CC_ANCHOR:x\n\theader X 1\n\treverse_proxy 127.0.0.1:80\n}\nhttp://app.example.com {\n\tredir https://{host}{uri}\n}\n"
	split := "app.example.com {\n\treverse_proxy 127.0.0.1:80\n}\napp.example.com {\n\trespond hi\n}\nhttp://app.example.com {\n\tredir https://{host}{uri}\n}\n"
	if strings.Join(siteHeaders(base), "|") != strings.Join(siteHeaders(same), "|") {
		t.Fatalf("code inside the block changed the headers: %v vs %v", siteHeaders(base), siteHeaders(same))
	}
	if strings.Join(siteHeaders(base), "|") == strings.Join(siteHeaders(split), "|") {
		t.Fatal("a split host was not detected")
	}
}
