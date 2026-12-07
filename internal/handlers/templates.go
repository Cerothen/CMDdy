package handlers

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Template library: reusable host and route configurations with {{variables}}.
// References to access lists, basic auth groups, forward auth providers and
// caddy-security policies are stored by name ("<field>_ref"), so templates can move
// between installations; they are matched again by name when a template is used.

const templateFormat = "cmddy-templates"

var templateVarRe = regexp.MustCompile(`\{\{\s*([a-zA-Z][a-zA-Z0-9_]{0,40})\s*\}\}`)

func tv(name, label, def string, req bool, help string) models.TemplateVar {
	return models.TemplateVar{Name: name, Label: label, Default: def, Required: req, Help: help}
}

var (
	varName     = tv("name", "Name", "", true, "Shown in the host list")
	varHostname = tv("hostname", "Hostname(s)", "", true, "One or more, e.g. app.example.com")
	varUpHost   = tv("upstream_host", "Backend address", "127.0.0.1", true, "Host name or IP of the service")
)

func builtinTemplate(id int64, kind, name, desc string, vars []models.TemplateVar, body string) models.Template {
	cat := "Generic"
	if kind == "route" {
		cat = "Routes"
	}
	return models.Template{ID: id, Kind: kind, Name: name, Description: desc, Variables: vars, Body: json.RawMessage(body), BuiltIn: true, Category: cat}
}

// builtin_templates.json holds the app templates (Jellyfin, Nextcloud, MeshCentral...),
// which used to be the host editor's presets.
//
//go:embed builtin_templates.json
var appTemplatesJSON []byte

func init() {
	var apps []models.Template
	if err := json.Unmarshal(appTemplatesJSON, &apps); err != nil {
		panic("builtin_templates.json: " + err.Error())
	}
	for i := range apps {
		apps[i].BuiltIn = true
	}
	builtinTemplates = append(builtinTemplates, apps...)
}

// builtinTemplates is the starter set (read-only; copy one to change it).
var builtinTemplates = []models.Template{
	builtinTemplate(-1, "host", "Reverse proxy", "Forward a site to a web service on your network.",
		[]models.TemplateVar{varName, varHostname, varUpHost, tv("upstream_port", "Backend port", "8080", true, ""), tv("scheme", "Backend scheme", "http", false, "http or https")},
		`{"name":"{{name}}","hostnames":"{{hostname}}","type":"reverse_proxy","dest_scheme":"{{scheme}}","dest_host":"{{upstream_host}}","dest_port":"{{upstream_port}}","websocket":true,"port_80":true,"port_443":true,"force_https":true,"tls_mode":"global"}`),
	builtinTemplate(-7, "host", "LAN-only admin panel", "A service reachable only from your local network.",
		[]models.TemplateVar{varName, varHostname, varUpHost, tv("upstream_port", "Backend port", "80", true, "")},
		`{"name":"{{name}}","hostnames":"{{hostname}}","type":"reverse_proxy","dest_scheme":"http","dest_host":"{{upstream_host}}","dest_port":"{{upstream_port}}","websocket":true,"lan_only":true,"port_80":true,"port_443":true,"force_https":true,"tls_mode":"global"}`),
	builtinTemplate(-8, "route", "API path to another backend", "Send one path (e.g. /api/*) to a different service.",
		[]models.TemplateVar{tv("path", "Path", "/api/*", true, ""), varUpHost, tv("upstream_port", "Backend port", "3000", true, ""), tv("strip", "Strip prefix", "", false, "e.g. /api")},
		`{"path_matcher":"{{path}}","type":"reverse_proxy","dest_scheme":"http","dest_host":"{{upstream_host}}","dest_port":"{{upstream_port}}","strip_prefix":"{{strip}}","websocket":true}`),
	builtinTemplate(-9, "route", "Static files under a path", "Serve a folder at a path (e.g. /downloads/*).",
		[]models.TemplateVar{tv("path", "Path", "/files/*", true, ""), tv("root", "Folder", "/srv/files", true, ""), tv("browse", "File listing (true/false)", "true", false, "")},
		`{"path_matcher":"{{path}}","type":"static","root_dir":"{{root}}","browse_enabled":"{{browse}}"}`),
}

func findBuiltin(id int64) *models.Template {
	for i := range builtinTemplates {
		if builtinTemplates[i].ID == id {
			t := builtinTemplates[i]
			return &t
		}
	}
	return nil
}

func (h *Handler) getTemplate(id int64) (*models.Template, error) {
	if id < 0 {
		if t := findBuiltin(id); t != nil {
			return t, nil
		}
		return nil, fmt.Errorf("template not found")
	}
	t, err := h.db.GetTemplate(id)
	if err != nil {
		return nil, fmt.Errorf("template not found")
	}
	return t, nil
}

func (h *Handler) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	saved, err := h.db.ListTemplates()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"templates": append(append([]models.Template{}, builtinTemplates...), saved...)})
}

// ---------- references by name ----------

var refFields = []string{"forward_auth_id", "basic_auth_group_id", "access_list_id", "security_policy_id"}

type refNames struct{ byID, byName map[string]map[string]string }

func (h *Handler) loadRefs() refNames {
	rn := refNames{byID: map[string]map[string]string{}, byName: map[string]map[string]string{}}
	add := func(field string, id int64, name string) {
		if rn.byID[field] == nil {
			rn.byID[field], rn.byName[field] = map[string]string{}, map[string]string{}
		}
		sid := strconv.FormatInt(id, 10)
		rn.byID[field][sid] = name
		rn.byName[field][strings.ToLower(name)] = sid
	}
	if l, err := h.db.ListForwardAuths(); err == nil {
		for _, x := range l {
			add("forward_auth_id", x.ID, x.Name)
		}
	}
	if l, err := h.db.ListBasicAuthGroups(); err == nil {
		for _, x := range l {
			add("basic_auth_group_id", x.ID, x.Name)
		}
	}
	if l, err := h.db.ListAccessLists(); err == nil {
		for _, x := range l {
			add("access_list_id", x.ID, x.Name)
		}
	}
	for _, x := range h.db.GetSecurityConfig().Policies {
		add("security_policy_id", x.ID, x.Name)
	}
	return rn
}

// idsToRefs replaces reference ids with names, anywhere in the JSON.
func idsToRefs(v interface{}, rn refNames) {
	switch x := v.(type) {
	case map[string]interface{}:
		for _, f := range refFields {
			if raw, ok := x[f]; ok {
				delete(x, f)
				if n, ok := raw.(json.Number); ok {
					if name := rn.byID[f][n.String()]; name != "" {
						x[f+"_ref"] = name
					}
				} else if n, ok := raw.(float64); ok {
					if name := rn.byID[f][strconv.FormatInt(int64(n), 10)]; name != "" {
						x[f+"_ref"] = name
					}
				}
			}
		}
		for _, c := range x {
			idsToRefs(c, rn)
		}
	case []interface{}:
		for _, c := range x {
			idsToRefs(c, rn)
		}
	}
}

// refsToIDs resolves names back to this installation's ids; unknown names are listed.
func refsToIDs(v interface{}, rn refNames, missing *[]string) {
	switch x := v.(type) {
	case map[string]interface{}:
		for _, f := range refFields {
			if raw, ok := x[f+"_ref"]; ok {
				delete(x, f+"_ref")
				name, _ := raw.(string)
				if id := rn.byName[f][strings.ToLower(name)]; id != "" {
					x[f] = json.Number(id)
				} else if name != "" {
					*missing = append(*missing, fmt.Sprintf("%s %q", strings.ReplaceAll(strings.TrimSuffix(f, "_id"), "_", " "), name))
				}
			}
		}
		for _, c := range x {
			refsToIDs(c, rn, missing)
		}
	case []interface{}:
		for _, c := range x {
			refsToIDs(c, rn, missing)
		}
	}
}

func decodeNumber(b []byte) (interface{}, error) {
	var v interface{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	err := dec.Decode(&v)
	return v, err
}

// Fields that describe an existing object, not its settings.
var stateFields = []string{"id", "host_id", "pending", "sort_order", "created_at", "updated_at", "can_edit", "route_count", "stats"}

func stripState(m map[string]interface{}) {
	for _, f := range stateFields {
		delete(m, f)
	}
}

// ---------- create / edit ----------

func validTemplate(t *models.Template) error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" || len(t.Name) > 100 {
		return fmt.Errorf("give the template a name (up to 100 characters)")
	}
	if t.Kind != "host" && t.Kind != "route" {
		return fmt.Errorf("kind must be host or route")
	}
	if len(t.Description) > 1000 {
		return fmt.Errorf("description too long")
	}
	v, err := decodeNumber(t.Body)
	if err != nil {
		return fmt.Errorf("the template body is not valid JSON: %v", err)
	}
	if _, ok := v.(map[string]interface{}); !ok {
		return fmt.Errorf("the template body must be a JSON object")
	}
	if len(t.Body) > 512<<10 {
		return fmt.Errorf("template too large")
	}
	seen := map[string]bool{}
	vars := t.Variables[:0:0]
	for _, x := range t.Variables {
		x.Name = strings.TrimSpace(x.Name)
		if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,40}$`).MatchString(x.Name) {
			return fmt.Errorf("variable %q: use letters, digits and _", x.Name)
		}
		if seen[x.Name] {
			continue
		}
		seen[x.Name] = true
		if x.Label == "" {
			x.Label = x.Name
		}
		vars = append(vars, x)
	}
	// Every {{variable}} in the body gets an entry.
	for _, m := range templateVarRe.FindAllStringSubmatch(string(t.Body), -1) {
		if !seen[m[1]] && m[1] != "first_hostname" {
			seen[m[1]] = true
			vars = append(vars, models.TemplateVar{Name: m[1], Label: m[1]})
		}
	}
	t.Variables = vars
	return nil
}

func (h *Handler) handleSaveTemplate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		models.Template
		FromHostID  int64 `json:"from_host_id"`
		FromRouteID int64 `json:"from_route_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	t := req.Template
	prevCode := ""
	if id, err := h.parseID(r); err == nil {
		if id < 0 {
			middleware.ErrorResponse(w, http.StatusBadRequest, "built-in templates can't be changed; save a copy")
			return
		}
		old, err := h.db.GetTemplate(id)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusNotFound, "template not found")
			return
		}
		prevCode = templateCode(old.Body)
		t.ID = id
	} else {
		t.ID = 0
	}
	if req.FromHostID != 0 || req.FromRouteID != 0 {
		body, vars, kind, err := h.templateFromExisting(r, req.FromHostID, req.FromRouteID)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
		t.Body, t.Variables, t.Kind = body, vars, kind
	}
	if err := validTemplate(&t); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.FromHostID != 0 || req.FromRouteID != 0 {
		prevCode = templateCode(t.Body) // copied from a saved host or route, not written here
	}
	if err := h.codeChangeErr(r, prevCode, templateCode(t.Body)); err != nil {
		middleware.ErrorResponse(w, http.StatusForbidden, err.Error())
		return
	}
	if err := h.db.SaveTemplate(&t); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "template_save", fmt.Sprintf("Template %q (%s) saved", t.Name, t.Kind))
	saved, _ := h.db.GetTemplate(t.ID)
	middleware.JSONResponse(w, http.StatusOK, saved)
}

// templateFromExisting turns a host (with its routes) or a route into a template body,
// with the obvious values made into variables.
func (h *Handler) templateFromExisting(r *http.Request, hostID, routeID int64) (json.RawMessage, []models.TemplateVar, string, error) {
	rn := h.loadRefs()
	marshal := func(v interface{}) (map[string]interface{}, error) {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		x, err := decodeNumber(b)
		if err != nil {
			return nil, err
		}
		m, _ := x.(map[string]interface{})
		return m, nil
	}
	setVar := func(m map[string]interface{}, field, varName string, vars *[]models.TemplateVar, label string) {
		if s, ok := m[field].(string); ok && strings.TrimSpace(s) != "" {
			*vars = append(*vars, models.TemplateVar{Name: varName, Label: label, Default: s, Required: true})
			m[field] = "{{" + varName + "}}"
		}
	}
	var vars []models.TemplateVar
	if hostID != 0 {
		host, ok := h.loadHostSectionNoWrite(r, hostID)
		if !ok {
			return nil, nil, "", fmt.Errorf("host not found")
		}
		m, err := marshal(host)
		if err != nil {
			return nil, nil, "", err
		}
		stripState(m)
		delete(m, "maintenance")
		setVar(m, "name", "name", &vars, "Name")
		setVar(m, "hostnames", "hostname", &vars, "Hostname(s)")
		setVar(m, "dest_host", "upstream_host", &vars, "Backend address")
		setVar(m, "dest_port", "upstream_port", &vars, "Backend port")
		if routes, err := h.db.ListRoutesByHost(hostID); err == nil && len(routes) > 0 {
			var rs []interface{}
			for _, rt := range routes {
				rm, err := marshal(rt)
				if err == nil {
					stripState(rm)
					rs = append(rs, rm)
				}
			}
			m["routes"] = rs
		}
		idsToRefs(m, rn)
		b, _ := json.Marshal(m)
		return b, vars, "host", nil
	}
	rt, err := h.db.GetRoute(routeID)
	if err != nil {
		return nil, nil, "", fmt.Errorf("route not found")
	}
	if _, ok := h.loadHostSectionNoWrite(r, rt.HostID); !ok {
		return nil, nil, "", fmt.Errorf("route not found")
	}
	m, err := marshal(rt)
	if err != nil {
		return nil, nil, "", err
	}
	stripState(m)
	setVar(m, "path_matcher", "path", &vars, "Path")
	setVar(m, "dest_host", "upstream_host", &vars, "Backend address")
	setVar(m, "dest_port", "upstream_port", &vars, "Backend port")
	idsToRefs(m, rn)
	b, _ := json.Marshal(m)
	return b, vars, "route", nil
}

// loadHostSectionNoWrite returns a host the user may see.
func (h *Handler) loadHostSectionNoWrite(r *http.Request, id int64) (*models.Host, bool) {
	host, err := h.db.GetHost(id)
	if err != nil || host == nil || !h.canViewHost(r, host) {
		return nil, false
	}
	return host, true
}

func (h *Handler) handleDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil || id < 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "built-in templates can't be removed")
		return
	}
	t, err := h.db.GetTemplate(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "template not found")
		return
	}
	if err := h.db.DeleteTemplate(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "template_delete", fmt.Sprintf("Template %q deleted", t.Name))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ---------- apply ----------

// fillTemplate replaces {{variables}} in every string of the body. A string that is
// exactly one variable becomes a number or boolean when the value is one.
func fillTemplate(v interface{}, values map[string]string) interface{} {
	switch x := v.(type) {
	case string:
		if m := templateVarRe.FindStringSubmatch(x); m != nil && m[0] == x {
			val := values[m[1]]
			switch {
			case val == "true" || val == "false":
				return val == "true"
			case regexp.MustCompile(`^-?\d{1,15}$`).MatchString(val) && isNumericField(x):
				return json.Number(val)
			}
			return val
		}
		return templateVarRe.ReplaceAllStringFunc(x, func(s string) string {
			return values[templateVarRe.FindStringSubmatch(s)[1]]
		})
	case map[string]interface{}:
		for k, c := range x {
			x[k] = fillTemplate(c, values)
		}
	case []interface{}:
		for i, c := range x {
			x[i] = fillTemplate(c, values)
		}
	}
	return v
}

// isNumericField: ports and similar fields are strings in CMDdy, so values stay text
// unless the template author typed a non-port variable; only l4 counts are numbers.
func isNumericField(string) bool { return false }

func (h *Handler) handleApplyTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	t, err := h.getTemplate(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, err.Error())
		return
	}
	var req struct {
		Values map[string]string `json:"values"`
		HostID int64             `json:"host_id"` // route templates: the host to add to
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	values := map[string]string{}
	for _, v := range t.Variables {
		val := strings.TrimSpace(req.Values[v.Name])
		if val == "" {
			val = v.Default
		}
		if v.Required && val == "" {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("%s is required", v.Label))
			return
		}
		values[v.Name] = val
	}
	// {{first_hostname}}: the first of the hostnames, without scheme, port or path.
	if f := strings.Fields(strings.ReplaceAll(values["hostname"], ",", " ")); len(f) > 0 {
		x := strings.TrimPrefix(strings.TrimPrefix(f[0], "https://"), "http://")
		if i := strings.IndexAny(x, ":/"); i >= 0 {
			x = x[:i]
		}
		values["first_hostname"] = x
	}
	body, err := decodeNumber(t.Body)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the template body is not valid JSON")
		return
	}
	if !h.isAdminReq(r) {
		if err := templateValuesErr(t.Body, values); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	body = fillTemplate(body, values)
	var missing []string
	refsToIDs(body, h.loadRefs(), &missing)
	m, _ := body.(map[string]interface{})
	stripState(m)
	// The custom code this template brings, as filled in: allowed for this apply only.
	allowedCode := map[string]bool{}
	if filled, err := json.Marshal(m); err == nil {
		var b struct {
			CustomConfig string `json:"custom_config"`
			Routes       []struct {
				CustomConfig string `json:"custom_config"`
			} `json:"routes"`
		}
		_ = json.Unmarshal(filled, &b)
		allowedCode[strings.TrimSpace(b.CustomConfig)] = true
		for _, rt := range b.Routes {
			allowedCode[strings.TrimSpace(rt.CustomConfig)] = true
		}
	}
	var routes []interface{}
	if t.Kind == "host" {
		routes, _ = m["routes"].([]interface{})
		delete(m, "routes")
	}
	call := func(path string, payload interface{}, hostID int64, fn http.HandlerFunc) (*httptest.ResponseRecorder, error) {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		r2 := r.Clone(context.WithValue(r.Context(), templateCodeKey{}, allowedCode))
		r2.Method = http.MethodPost
		r2.URL.Path = path
		r2.Body = io.NopCloser(bytes.NewReader(b))
		r2.ContentLength = int64(len(b))
		if hostID != 0 {
			r2.SetPathValue("id", strconv.FormatInt(hostID, 10))
		}
		rec := httptest.NewRecorder()
		fn(rec, r2)
		return rec, nil
	}
	forward := func(rec *httptest.ResponseRecorder) {
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}
	if t.Kind == "route" {
		if req.HostID == 0 {
			middleware.ErrorResponse(w, http.StatusBadRequest, "choose the host to add the route to")
			return
		}
		rec, err := call(fmt.Sprintf("/api/hosts/%d/routes", req.HostID), m, req.HostID, h.handleCreateRoute)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rec.Code < 300 {
			h.auditLog(r, "template_apply", fmt.Sprintf("Route created from template %q", t.Name))
		}
		forward(rec)
		return
	}
	rec, err := call("/api/hosts", m, 0, h.handleCreateHost)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec.Code >= 300 {
		forward(rec)
		return
	}
	var created models.Host
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	var routeErrs []string
	for i, rt := range routes {
		rr, err := call(fmt.Sprintf("/api/hosts/%d/routes", created.ID), rt, created.ID, h.handleCreateRoute)
		if err != nil || rr.Code >= 300 {
			msg := ""
			if rr != nil {
				msg = strings.TrimSpace(rr.Body.String())
			}
			routeErrs = append(routeErrs, fmt.Sprintf("route %d: %s", i+1, msg))
		}
	}
	h.auditLog(r, "template_apply", fmt.Sprintf("Host %q created from template %q", created.Name, t.Name))
	middleware.JSONResponse(w, http.StatusCreated, map[string]interface{}{"host": created, "missing_refs": missing, "route_errors": routeErrs})
}

// ---------- export / import ----------

type templateFile struct {
	Format    string            `json:"format"`
	Version   int               `json:"version"`
	Exported  time.Time         `json:"exported"`
	Templates []models.Template `json:"templates"`
}

func (h *Handler) handleExportTemplates(w http.ResponseWriter, r *http.Request) {
	all, err := h.db.ListTemplates()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	all = append(append([]models.Template{}, builtinTemplates...), all...)
	want := map[int64]bool{}
	for _, s := range strings.Split(r.URL.Query().Get("ids"), ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			want[id] = true
		}
	}
	out := templateFile{Format: templateFormat, Version: 1, Exported: time.Now().UTC(), Templates: []models.Template{}}
	for _, t := range all {
		if len(want) > 0 && !want[t.ID] {
			continue
		}
		if len(want) == 0 && t.BuiltIn {
			continue // "everything" means the library's own templates
		}
		t.ID, t.BuiltIn = 0, false
		out.Templates = append(out.Templates, t)
	}
	if len(out.Templates) == 0 {
		middleware.ErrorResponse(w, http.StatusNotFound, "no templates to export")
		return
	}
	name := "cmddy-templates.json"
	if len(out.Templates) == 1 {
		name = "cmddy-template-" + strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(out.Templates[0].Name), "-"), "-") + ".json"
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	sendDownload(w, name, "application/json", b)
}

func (h *Handler) handleImportTemplates(w http.ResponseWriter, r *http.Request) {
	var f templateFile
	if err := decodeJSON(r, &f); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "this is not a CMDdy template file")
		return
	}
	if f.Format != templateFormat || f.Version != 1 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "this is not a CMDdy template file (format "+f.Format+")")
		return
	}
	existing, _ := h.db.ListTemplates()
	names := map[string]bool{}
	for _, t := range append(existing, builtinTemplates...) {
		names[strings.ToLower(t.Kind+"/"+t.Name)] = true
	}
	var imported []string
	var problems []string
	for _, t := range f.Templates {
		t.ID, t.BuiltIn = 0, false
		if err := firstErr(validTemplate(&t), h.codeChangeErr(r, "", templateCode(t.Body))); err != nil {
			problems = append(problems, fmt.Sprintf("%q: %v", t.Name, err))
			continue
		}
		base := t.Name
		for n := 2; names[strings.ToLower(t.Kind+"/"+t.Name)]; n++ {
			t.Name = fmt.Sprintf("%s (%d)", base, n)
		}
		names[strings.ToLower(t.Kind+"/"+t.Name)] = true
		if err := h.db.SaveTemplate(&t); err != nil {
			problems = append(problems, fmt.Sprintf("%q: %v", t.Name, err))
			continue
		}
		imported = append(imported, t.Name)
	}
	sort.Strings(imported)
	if len(imported) > 0 {
		h.auditLog(r, "template_import", fmt.Sprintf("Imported %d template(s): %s", len(imported), strings.Join(imported, ", ")))
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"imported": imported, "problems": problems})
}
