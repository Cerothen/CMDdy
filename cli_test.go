package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/config"
	"github.com/Cerothen/CMDdy/internal/database"
)

func TestCLIDefaultURL(t *testing.T) {
	cases := []struct{ listen, uiTLS, want string }{
		{":8443", "", "http://127.0.0.1:8443"},
		{"0.0.0.0:9443", "", "http://127.0.0.1:9443"},
		{"[::]:10440", "", "http://127.0.0.1:10440"},
		{"localhost:8443", "", "http://localhost:8443"},
		{"[::1]:8443", "", "http://[::1]:8443"},
		{"192.168.1.5:8443", "", "https://192.168.1.5:8443"},
		{"192.168.1.5:8443", "off", "http://192.168.1.5:8443"},
	}
	for _, c := range cases {
		got, _ := cliDefaultURL(&config.Config{ListenAddr: c.listen, UITLS: c.uiTLS}, t.TempDir())
		if got != c.want {
			t.Errorf("%s (ui_tls %q): %s, want %s", c.listen, c.uiTLS, got, c.want)
		}
	}
}

func TestCLINotACommand(t *testing.T) {
	for _, args := range [][]string{nil, {"--version"}, {"-datadir", "x"}, {"serve"}} {
		if _, ok := runSubcommand(args, &bytes.Buffer{}, &bytes.Buffer{}); ok {
			t.Errorf("%v handled as a command", args)
		}
	}
	var errb bytes.Buffer
	if code, ok := runSubcommand([]string{"caddy", "restart"}, &bytes.Buffer{}, &errb); !ok || code != 1 {
		t.Errorf("caddy restart: code %d ok %v", code, ok)
	}
	if code, _ := runSubcommand([]string{"status", "--url", "http://127.0.0.1:1", "--token", ""}, &bytes.Buffer{}, &errb); code != 1 ||
		!strings.Contains(errb.String(), "no API token") {
		t.Errorf("missing token: code %d, %q", code, errb.String())
	}
}

func TestCLITokenCreate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	dbPath := filepath.Join(dir, "cmddy.db")
	if err := os.WriteFile(cfgPath, []byte("username: boss\npassword_hash: x\ndb_path: "+dbPath+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := database.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateUser("viewer1", "x", "viewer"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code, _ := runSubcommand(append([]string{"token", "create", "--config", cfgPath, "--datadir", dir}, args...), &out, &errb)
		return code, strings.TrimSpace(out.String()), errb.String()
	}
	code, adminTok, msg := run()
	if code != 0 || !strings.HasPrefix(adminTok, auth.TokenPrefix) {
		t.Fatalf("admin token: code %d out %q err %q", code, adminTok, msg)
	}
	code, viewTok, msg := run("--user", "viewer1", "--name", "ci", "--expires-days", "7")
	if code != 0 || !strings.HasPrefix(viewTok, auth.TokenPrefix) {
		t.Fatalf("viewer token: code %d out %q err %q", code, viewTok, msg)
	}
	if code, _, msg := run("--user", "nobody"); code != 1 || !strings.Contains(msg, `no user "nobody"`) {
		t.Errorf("unknown user: code %d err %q", code, msg)
	}
	if code, _, _ := run("--expires-days", "-1"); code != 1 {
		t.Errorf("negative expiry accepted")
	}

	db, err = database.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := auth.New(db, "boss", "x")
	s, err := a.ValidateAPIToken(adminTok, "127.0.0.1")
	if err != nil || s.Username != "boss" || s.Role != "admin" || !s.TokenAdmin || s.TokenScopes["caddy"] != "edit" {
		t.Errorf("admin token session %+v, %v", s, err)
	}
	s, err = a.ValidateAPIToken(viewTok, "127.0.0.1")
	if err != nil || s.Username != "viewer1" || s.TokenAdmin || s.TokenName != "ci" || s.TokenScopes["settings"] != "view" {
		t.Errorf("viewer token session %+v, %v", s, err)
	}
	ts, _ := db.ListAPITokens("viewer1")
	if len(ts) != 1 || ts[0].ExpiresAt == nil {
		t.Errorf("viewer tokens %+v", ts)
	}
}

func TestCLIRemoteCommands(t *testing.T) {
	const tok = "cmddy_pat_test"
	var calls []string
	var installTag string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid token"}`))
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/status":
			_, _ = w.Write([]byte(`{"running":true,"pid":42,"uptime":"1h0m0s","pending_reload":true,"pending_hosts":2,"http_port":80,"https_port":443,"caddy_bin":"/usr/bin/caddy","caddy_available":true}`))
		case "GET /api/hosts":
			_, _ = w.Write([]byte(`[{"id":2,"name":"Two","hostnames":"b.example","enabled":false},{"id":1,"name":"One","hostnames":"a.example\nwww.a.example","enabled":true,"pending":true}]`))
		case "GET /api/health":
			_, _ = w.Write([]byte(`{"1":{"host_id":1,"state":"up","overall":"partial"}}`))
		case "POST /api/caddy/reload":
			var in map[string]bool
			_ = json.NewDecoder(r.Body).Decode(&in)
			if !in["allow_missing"] {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"1 configured feature(s) need plugins","code":"missing_plugins"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"reloaded"}`))
		case "POST /api/caddy/stop":
			_, _ = w.Write([]byte(`{"status":"stopped"}`))
		case "GET /api/updates/releases":
			_, _ = w.Write([]byte(`{"current":"v2026.12.01.1000","releases":[{"tag":"v2026.12.10.1000","prerelease":true},{"tag":"v2026.12.05.1000"},{"tag":"v2026.11.01.1000"}]}`))
		case "POST /api/updates/install":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			installTag = in["tag"]
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code, _ := runSubcommand(append(args, "--url", srv.URL, "--token", tok), &out, &errb)
		return code, out.String(), errb.String()
	}
	if code, out, msg := run("status"); code != 0 || !strings.Contains(out, "running (pid 42, up 1h0m0s)") || !strings.Contains(out, "yes (2 host(s) changed)") {
		t.Errorf("status: %d %q %q", code, out, msg)
	}
	code, out, msg := run("hosts")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 3 || !strings.Contains(lines[1], "a.example,www.a.example") || !strings.Contains(lines[1], "partial") ||
		!strings.Contains(lines[2], "Two") || !strings.Contains(lines[2], "no") {
		t.Errorf("hosts: %d %q %q", code, out, msg)
	}
	if code, _, msg := run("caddy", "reload"); code != 1 || !strings.Contains(msg, "need plugins") {
		t.Errorf("reload without --allow-missing: %d %q", code, msg)
	}
	if code, out, _ := run("caddy", "reload", "--allow-missing"); code != 0 || out != "Caddy reloaded.\n" {
		t.Errorf("reload: %d %q", code, out)
	}
	if code, out, _ := run("caddy", "stop"); code != 0 || out != "Caddy stopped.\n" {
		t.Errorf("stop: %d %q", code, out)
	}
	if code, _, _ := run("update"); code != 0 || installTag != "v2026.12.05.1000" {
		t.Errorf("update: %d tag %q", code, installTag)
	}
	if code, _, _ := run("update", "--prerelease"); code != 0 || installTag != "v2026.12.10.1000" {
		t.Errorf("update --prerelease: %d tag %q", code, installTag)
	}
	var out2, errb bytes.Buffer
	if code, _ := runSubcommand([]string{"status", "--url", srv.URL, "--token", "bad"}, &out2, &errb); code != 1 || !strings.Contains(errb.String(), "invalid token") {
		t.Errorf("bad token: %q", errb.String())
	}
	if len(calls) == 0 {
		t.Error("no API calls made")
	}
}
