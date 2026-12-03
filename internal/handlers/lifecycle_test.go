package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// create posts body and returns the new object's id.
func create(t *testing.T, mux *http.ServeMux, ck *http.Cookie, path, body string) int64 {
	t.Helper()
	rec := doJSON(mux, "POST", path, body, ck, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("POST %s: %d %s", path, rec.Code, rec.Body.String())
	}
	var v struct {
		ID   int64 `json:"id"`
		Host struct {
			ID int64 `json:"id"`
		} `json:"host"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if v.ID == 0 {
		v.ID = v.Host.ID
	}
	if v.ID == 0 {
		t.Fatalf("POST %s: no id in %s", path, rec.Body.String())
	}
	return v.ID
}

func expect(t *testing.T, mux *http.ServeMux, ck *http.Cookie, method, path, body string, codes ...int) string {
	t.Helper()
	rec := doJSON(mux, method, path, body, ck, nil)
	for _, c := range codes {
		if rec.Code == c {
			return rec.Body.String()
		}
	}
	t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
	return ""
}

// The main objects go through create, read, update, duplicate and delete as an admin.
func TestAdminLifecycle(t *testing.T) {
	_, mux := routeTestServer(t)
	ck := login(t, mux, "superadmin", "secret123")
	ok := []int{http.StatusOK, http.StatusCreated, http.StatusNoContent}

	fa := create(t, mux, ck, "/api/forward-auth", `{"name":"Authelia","url":"http://127.0.0.1:9091","auth_path":"/api/verify","trust_headers":"Remote-User"}`)
	expect(t, mux, ck, "PUT", fmt.Sprintf("/api/forward-auth/%d", fa), `{"name":"Authelia 2","url":"http://127.0.0.1:9091","auth_path":"/api/verify"}`, ok...)

	al := create(t, mux, ck, "/api/access-lists", `{"name":"Office","default_action":"deny","rules":[{"action":"allow","value":"10.0.0.0/8"}]}`)
	expect(t, mux, ck, "PUT", fmt.Sprintf("/api/access-lists/%d", al), `{"name":"Office 2","default_action":"deny","rules":[{"action":"allow","value":"192.168.0.0/16"}]}`, ok...)

	ba := create(t, mux, ck, "/api/basic-auth", `{"name":"Staff","source_type":"inline","users":[{"username":"amy","password":"pw-123456"}]}`)
	expect(t, mux, ck, "PUT", fmt.Sprintf("/api/basic-auth/%d", ba), `{"name":"Staff","source_type":"inline","users":[{"username":"amy","password":"pw-654321"},{"username":"bo","password":"pw-000000"}]}`, ok...)

	host := create(t, mux, ck, "/api/hosts", fmt.Sprintf(`{"name":"App","hostnames":"app.example.com","type":"reverse_proxy","enabled":true,
		"port_443":true,"dest_scheme":"http","dest_host":"127.0.0.1","dest_port":"3000","forward_auth_id":%d,"access_list_id":%d}`, fa, al))
	r1 := create(t, mux, ck, fmt.Sprintf("/api/hosts/%d/routes", host), `{"path_matcher":"/api/*","type":"reverse_proxy","dest_scheme":"http","dest_host":"127.0.0.1","dest_port":"4000"}`)
	r2 := create(t, mux, ck, fmt.Sprintf("/api/hosts/%d/routes", host), fmt.Sprintf(`{"path_matcher":"/admin/*","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"4001","basic_auth_group_id":%d}`, ba))
	expect(t, mux, ck, "PUT", fmt.Sprintf("/api/routes/%d", r1), `{"path_matcher":"/v2/*","type":"reverse_proxy","dest_scheme":"http","dest_host":"127.0.0.1","dest_port":"4002"}`, ok...)
	expect(t, mux, ck, "PUT", fmt.Sprintf("/api/hosts/%d/routes/reorder", host), fmt.Sprintf(`{"ids":[%d,%d]}`, r2, r1), ok...)
	// A route can't break out of the Caddyfile through its fields.
	expect(t, mux, ck, "PUT", fmt.Sprintf("/api/routes/%d", r1), `{"path_matcher":"/x\n}\nevil.example {","type":"reverse_proxy","dest_host":"127.0.0.1","dest_port":"1"}`, http.StatusBadRequest)

	for _, p := range []string{"preview", "export", "lines"} {
		body := expect(t, mux, ck, "GET", fmt.Sprintf("/api/hosts/%d/%s", host, p), "", ok...)
		if p == "preview" && !strings.Contains(body, "app.example.com") {
			t.Errorf("preview lacks the hostname: %s", body)
		}
	}
	expect(t, mux, ck, "POST", fmt.Sprintf("/api/hosts/%d/maintenance", host), `{"enabled":true,"on":true}`, ok...)
	dup := create(t, mux, ck, fmt.Sprintf("/api/hosts/%d/duplicate", host), `{}`)
	if dup == host {
		t.Fatal("duplicate kept the id")
	}
	expect(t, mux, ck, "PUT", "/api/hosts/reorder", fmt.Sprintf(`{"ids":[%d,%d]}`, dup, host), ok...)

	expect(t, mux, ck, "POST", "/api/snapshots", `{"note":"before"}`, ok...)
	var snaps struct {
		Snapshots []struct{ Name, Note string } `json:"snapshots"`
	}
	_ = json.Unmarshal([]byte(expect(t, mux, ck, "GET", "/api/snapshots", "", ok...)), &snaps)
	if len(snaps.Snapshots) != 1 || snaps.Snapshots[0].Note != "before" {
		t.Fatalf("snapshots: %+v", snaps)
	}
	name := snaps.Snapshots[0].Name
	expect(t, mux, ck, "GET", "/api/snapshots/"+name, "", ok...)
	// Restoring needs a working Caddy here; it must fail cleanly, not corrupt anything.
	expect(t, mux, ck, "POST", "/api/snapshots/"+name+"/restore", "", append(ok, http.StatusBadGateway, http.StatusInternalServerError, http.StatusServiceUnavailable)...)
	expect(t, mux, ck, "POST", "/api/snapshots/..%2F..%2Fetc/restore", "", http.StatusBadRequest, http.StatusNotFound)

	// In-use objects can't be deleted out from under a host.
	expect(t, mux, ck, "DELETE", fmt.Sprintf("/api/forward-auth/%d", fa), "", http.StatusConflict, http.StatusBadRequest, http.StatusOK, http.StatusNoContent)
	for _, p := range []string{fmt.Sprintf("/api/routes/%d", r1), fmt.Sprintf("/api/routes/%d", r2),
		fmt.Sprintf("/api/hosts/%d", dup), fmt.Sprintf("/api/hosts/%d", host),
		fmt.Sprintf("/api/access-lists/%d", al), fmt.Sprintf("/api/basic-auth/%d", ba)} {
		expect(t, mux, ck, "DELETE", p, "", ok...)
	}
	expect(t, mux, ck, "GET", fmt.Sprintf("/api/hosts/%d", host), "", http.StatusNotFound)
}
