package handlers

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// Security: the API refuses hosts, routes and custom code that would publish CMDdy's data
// folder or proxy to Caddy's admin API, and still accepts ordinary ones.
func TestAPIRefusesDataDirAndAdminAPI(t *testing.T) {
	h, mux := routeTestServer(t)
	admin := login(t, mux, "superadmin", "secret123")
	data := filepath.ToSlash(h.dataDir)
	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	post := func(path string, body any) (int, string) {
		rec := doJSON(mux, "POST", path, js(body), admin, nil)
		return rec.Code, rec.Body.String()
	}
	host := func(extra map[string]any) map[string]any {
		m := map[string]any{"name": "t", "hostnames": "t" + itoa(int64(len(extra)*7+len(js(extra)))) + ".example.com", "type": "reverse_proxy",
			"dest_host": "10.0.0.2", "dest_port": "80", "enabled": true}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	bad := []map[string]any{
		{"type": "static", "root_dir": data},
		{"type": "static", "root_dir": "", "browse_enabled": true},
		{"type": "static", "root_dir": ".."},
		{"type": "static", "root_dir": "/"},
		{"dest_host": "unix/" + data + "/caddy/admin.sock", "dest_port": ""},
		{"dest_host": "127.0.0.1", "dest_port": "1"}, // the test server's admin API port
		{"type": "custom", "custom_config": "root * " + data + "\nfile_server browse"},
		{"proxy_headers": map[string]any{"custom_down": "X-Leak {file." + data + "/secret.key}"}},
	}
	for _, b := range bad {
		if code, body := post("/api/hosts", host(b)); code != http.StatusBadRequest {
			t.Errorf("host %v: got %d %s, want 400", b, code, body)
		}
	}
	code, body := post("/api/hosts", host(map[string]any{"type": "static", "root_dir": "/srv/www"}))
	if code != http.StatusCreated {
		t.Fatalf("ordinary static host: %d %s", code, body)
	}
	var created struct{ ID int64 }
	_ = json.Unmarshal([]byte(body), &created)
	id := itoa(created.ID)
	for _, rt := range []map[string]any{
		{"path_matcher": "/a/*", "type": "static", "root_dir": data + "/caddy"},
		{"path_matcher": "/b/*", "type": "reverse_proxy", "dest_host": "localhost", "dest_port": "1"},
	} {
		if code, body := post("/api/hosts/"+id+"/routes", rt); code != http.StatusBadRequest {
			t.Errorf("route %v: got %d %s, want 400", rt, code, body)
		}
	}
	if code, body := post("/api/custom-blocks", map[string]any{"host_id": created.ID, "line_index": 1,
		"content": `respond "{file.../secret.key}"`}); code != http.StatusBadRequest || !strings.Contains(body, "file") {
		t.Errorf("custom block reading a key: got %d %s", code, body)
	}
}

// Security: raw Caddyfile code and new Build Center plugins are admin-only; an editor
// can still change other fields of a host whose code an admin wrote.
func TestCustomCodeAndPluginsAdminOnly(t *testing.T) {
	h, mux := routeTestServer(t)
	if _, err := h.db.CreateUser("ed", mustHash(t, "pw2"), "editor"); err != nil {
		t.Fatal(err)
	}
	admin := login(t, mux, "superadmin", "secret123")
	ed := login(t, mux, "ed", "pw2")
	call := func(ck *http.Cookie, method, path, body string) (int, string) {
		rec := doJSON(mux, method, path, body, ck, nil)
		return rec.Code, rec.Body.String()
	}
	if code, body := call(ed, "POST", "/api/hosts", `{"name":"c","hostnames":"c.example.com","type":"custom","custom_config":"respond \"hi\""}`); code != http.StatusForbidden {
		t.Errorf("editor custom host: %d %s", code, body)
	}
	code, body := call(admin, "POST", "/api/hosts", `{"name":"c","hostnames":"c.example.com","type":"custom","custom_config":"respond \"hi\""}`)
	if code != http.StatusCreated {
		t.Fatalf("admin custom host: %d %s", code, body)
	}
	var hst struct{ ID int64 }
	_ = json.Unmarshal([]byte(body), &hst)
	id := itoa(hst.ID)
	if code, body := call(ed, "PUT", "/api/hosts/"+id, `{"name":"c","hostnames":"c.example.com","type":"custom","custom_config":"respond \"pwned\""}`); code != http.StatusForbidden {
		t.Errorf("editor changed custom code: %d %s", code, body)
	}
	if code, body := call(ed, "PUT", "/api/hosts/"+id, `{"name":"renamed","hostnames":"c.example.com","type":"custom","custom_config":"respond \"hi\""}`); code != http.StatusOK {
		t.Errorf("editor rename with unchanged code: %d %s", code, body)
	}
	if code, body := call(ed, "POST", "/api/hosts/"+id+"/routes", `{"path_matcher":"/x/*","type":"custom","custom_config":"respond \"x\""}`); code != http.StatusForbidden {
		t.Errorf("editor route code: %d %s", code, body)
	}
	if code, body := call(ed, "POST", "/api/custom-blocks", `{"host_id":`+id+`,"line_index":1,"content":"respond \"x\""}`); code != http.StatusForbidden {
		t.Errorf("editor custom block: %d %s", code, body)
	}
	if code, body := call(ed, "POST", "/api/plugins", `{"module_path":"github.com/example/plugin"}`); code != http.StatusForbidden {
		t.Errorf("editor plugin add: %d %s", code, body)
	}
	if code, body := call(ed, "POST", "/api/import/preview", `{"kind":"caddyfile","content":"d.example.com {\n\trespond \"x\"\n}\n"}`); code == http.StatusOK && !strings.Contains(body, "only admins") {
		t.Errorf("editor import of custom code not flagged: %s", body)
	}
}

// Security: editors can't create, import or change templates that carry custom code
// (an admin applying one would put the editor's code into Caddy).
func TestTemplateCustomCodeAdminOnly(t *testing.T) {
	h, mux := routeTestServer(t)
	if _, err := h.db.CreateUser("ed", mustHash(t, "pw2"), "editor"); err != nil {
		t.Fatal(err)
	}
	admin := login(t, mux, "superadmin", "secret123")
	ed := login(t, mux, "ed", "pw2")
	call := func(ck *http.Cookie, method, path, body string) (int, string) {
		rec := doJSON(mux, method, path, body, ck, nil)
		return rec.Code, rec.Body.String()
	}
	withCode := `{"kind":"host","name":"T","body":{"name":"t","hostnames":"t.example.com","type":"custom","custom_config":"respond \"hi\""}}`
	noCode := `{"kind":"host","name":"P","body":{"name":"p","hostnames":"p.example.com","type":"reverse_proxy","dest_host":"10.0.0.1","dest_port":"80","routes":[{"path_matcher":"/a/*","type":"reverse_proxy","dest_host":"10.0.0.2","dest_port":"80"}]}}`
	if code, body := call(ed, "POST", "/api/templates", withCode); code != http.StatusForbidden {
		t.Errorf("editor template with code: %d %s", code, body)
	}
	if code, body := call(ed, "POST", "/api/templates", noCode); code != http.StatusOK {
		t.Errorf("editor template without code: %d %s", code, body)
	}
	code, body := call(admin, "POST", "/api/templates", withCode)
	if code != http.StatusOK {
		t.Fatalf("admin template: %d %s", code, body)
	}
	var tpl struct{ ID int64 }
	_ = json.Unmarshal([]byte(body), &tpl)
	path := "/api/templates/" + itoa(tpl.ID)
	if code, body := call(ed, "PUT", path, strings.Replace(withCode, `\"hi\"`, `\"pwned\"`, 1)); code != http.StatusForbidden {
		t.Errorf("editor changed template code: %d %s", code, body)
	}
	if code, body := call(ed, "PUT", path, strings.Replace(withCode, `"name":"T"`, `"name":"Renamed"`, 1)); code != http.StatusOK {
		t.Errorf("editor rename with unchanged code: %d %s", code, body)
	}
	// Applying a saved template with custom code is allowed; values filled into the code
	// must be plain tokens.
	vt := `{"kind":"host","name":"V","variables":[{"name":"hostname","label":"Hostname","required":true}],` +
		`"body":{"name":"v","hostnames":"{{hostname}}","type":"custom","custom_config":"respond \"{{first_hostname}}\""}}`
	code, body = call(admin, "POST", "/api/templates", vt)
	if code != http.StatusOK {
		t.Fatalf("admin template with variable: %d %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &tpl)
	apply := "/api/templates/" + itoa(tpl.ID) + "/apply"
	if code, body := call(ed, "POST", apply, `{"values":{"hostname":"ok.example.com"}}`); code >= 300 {
		t.Errorf("editor apply template with code: %d %s", code, body)
	}
	for _, v := range []string{`x.example.com"
}
evil.example.com {
	respond pwned
`, "{env.X}"} {
		vb, _ := json.Marshal(map[string]any{"values": map[string]string{"hostname": v}})
		if code, body := call(ed, "POST", apply, string(vb)); code < 300 {
			t.Errorf("editor apply with value %q in code: %d %s", v, code, body)
		}
	}
	imp := `{"format":"cmddy-templates","version":1,"templates":[` + withCode + `]}`
	if code, body := call(ed, "POST", "/api/templates/import", imp); code == http.StatusOK && !strings.Contains(body, "only admins") {
		t.Errorf("editor template import with code: %d %s", code, body)
	}
}
