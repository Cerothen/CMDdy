package handlers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/Cerothen/CMDdy/internal/importer"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

type importRequest struct {
	Kind      string `json:"kind"`        // caddyfile or npm
	Content   string `json:"content"`     // pasted text
	ContentB4 string `json:"content_b64"` // uploaded file (base64)
	Selected  []int  `json:"selected"`    // apply: candidate indexes to create
	Enable    bool   `json:"enable"`      // apply: enable the new hosts right away
}

type importPreview struct {
	importer.Candidate
	Conflict string `json:"conflict,omitempty"` // an existing host already uses a hostname
	Error    string `json:"error,omitempty"`    // would be refused by the host checks
}

func (h *Handler) parseImport(w http.ResponseWriter, r *http.Request) (*importRequest, []importPreview, []string, bool) {
	var in importRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 40<<20)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body (files up to 20 MB)")
		return nil, nil, nil, false
	}
	data := []byte(in.Content)
	if in.ContentB4 != "" {
		b, err := base64.StdEncoding.DecodeString(in.ContentB4)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, "the uploaded file could not be read")
			return nil, nil, nil, false
		}
		data = b
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "paste a configuration or choose a file")
		return nil, nil, nil, false
	}
	var cands []importer.Candidate
	var warns []string
	var err error
	switch in.Kind {
	case "caddyfile":
		cands, warns, err = importer.ParseCaddyfile(string(data))
	case "npm":
		cands, warns, err = importer.ParseNPM(data)
	default:
		err = fmt.Errorf("choose what to import: a Caddyfile or Nginx Proxy Manager")
	}
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return nil, nil, nil, false
	}
	used := map[string]string{}
	if hosts, err := h.db.ListHosts(); err == nil {
		for _, x := range hosts {
			for _, n := range splitHostnames(x.Hostnames) {
				used[strings.ToLower(n)] = x.Name
			}
		}
	}
	out := make([]importPreview, 0, len(cands))
	for _, c := range cands {
		p := importPreview{Candidate: c}
		if p.Routes == nil {
			p.Routes = []models.Route{}
		}
		if p.Notes == nil {
			p.Notes = []string{}
		}
		for _, n := range splitHostnames(c.Host.Hostnames) {
			if owner, ok := used[strings.ToLower(n)]; ok {
				p.Conflict = n + " is already used by " + owner
				break
			}
		}
		test := c.Host
		if err := firstErr(normalizeHost(&test), h.checkHostRefs(&test)); err != nil {
			p.Error = err.Error()
		}
		for i := range c.Routes {
			rt := c.Routes[i]
			if err := firstErr(validateRouteText(&rt), h.checkRouteRefs(&rt)); err != nil && p.Error == "" {
				p.Error = "route " + rt.PathMatcher + ": " + err.Error()
			}
		}
		if err := h.importCodeErr(r, &c.Host, c.Routes); err != nil && p.Error == "" {
			p.Error = err.Error()
		}
		out = append(out, p)
	}
	if warns == nil {
		warns = []string{}
	}
	return &in, out, warns, true
}

// POST /api/import/preview: what would be imported (nothing is saved).
func (h *Handler) handleImportPreview(w http.ResponseWriter, r *http.Request) {
	_, list, warns, ok := h.parseImport(w, r)
	if !ok {
		return
	}
	// The caddy-l4 reminder only matters when the running Caddy lacks the plugin.
	if l4, err := h.plugins.HasL4Support(); err == nil && l4 {
		for i := range list {
			list[i].Notes = slices.DeleteFunc(list[i].Notes, func(n string) bool { return strings.HasPrefix(n, "Layer 4 hosts need the caddy-l4 plugin") })
		}
	}
	// Passwords and hashes stay on the server; the preview only names the users.
	for i := range list {
		if g := list[i].BasicAuth; g != nil {
			c := *g
			c.Users = nil
			for _, u := range g.Users {
				c.Users = append(c.Users, models.BasicAuthUser{Username: u.Username})
			}
			list[i].BasicAuth = &c
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"candidates": list, "warnings": warns})
}

// POST /api/import/apply: creates the selected hosts (disabled unless enable is set).
func (h *Handler) handleImportApply(w http.ResponseWriter, r *http.Request) {
	in, list, _, ok := h.parseImport(w, r)
	if !ok {
		return
	}
	order := 0
	if hosts, err := h.db.ListHosts(); err == nil {
		for _, x := range hosts {
			if x.SortOrder >= order {
				order = x.SortOrder + 1
			}
		}
	}
	var created []map[string]any
	var skipped []string
	for _, idx := range in.Selected {
		if idx < 0 || idx >= len(list) {
			continue
		}
		p := list[idx]
		if p.Conflict != "" || p.Error != "" {
			skipped = append(skipped, p.Host.Name+": "+p.Conflict+p.Error)
			continue
		}
		host := p.Host
		host.Enabled = in.Enable
		host.SortOrder = order
		order++
		if len(p.Notes) > 0 {
			note := "Imported from " + p.Source + ".\n- " + strings.Join(p.Notes, "\n- ")
			if host.ImportNotes != "" {
				note += "\n\n" + host.ImportNotes
			}
			host.ImportNotes = note
		}
		if err := h.importRefs(r, &p.Candidate, &host); err != nil {
			skipped = append(skipped, host.Name+": "+err.Error())
			continue
		}
		if err := firstErr(normalizeHost(&host), h.checkHostRefs(&host)); err != nil {
			skipped = append(skipped, host.Name+": "+err.Error())
			continue
		}
		if !h.canEditHost(r, &host) {
			skipped = append(skipped, host.Name+": not allowed")
			continue
		}
		id, err := h.db.CreateHost(&host)
		if err != nil {
			skipped = append(skipped, host.Name+": "+err.Error())
			continue
		}
		for i, rt := range p.Routes {
			rt.HostID, rt.SortOrder = id, i
			_, _ = h.db.CreateRoute(&rt)
		}
		created = append(created, map[string]any{"id": id, "name": host.Name, "routes": len(p.Routes)})
		h.auditLog(r, "host_import", fmt.Sprintf("Imported host %s (%s) from %s", host.Name, host.Hostnames, in.Kind))
	}
	if created == nil {
		created = []map[string]any{}
	}
	if skipped == nil {
		skipped = []string{}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"created": created, "skipped": skipped})
}

// importRefs creates (or reuses, by name) the access list and basic auth group an
// imported host brings along, and assigns them to the host.
func (h *Handler) importRefs(r *http.Request, c *importer.Candidate, host *models.Host) error {
	if c.AccessList != nil {
		var id int64
		if lists, err := h.db.ListAccessLists(); err == nil {
			for _, x := range lists {
				if strings.EqualFold(x.Name, c.AccessList.Name) {
					id = x.ID
				}
			}
		}
		if id == 0 {
			a := *c.AccessList
			if err := validateAccessList(&a); err != nil {
				return fmt.Errorf("access list %s: %v", a.Name, err)
			}
			var err error
			if id, err = h.db.CreateAccessList(&a); err != nil {
				return err
			}
			h.auditLog(r, "access_list_create", "Created IP access list (import): "+a.Name)
		}
		host.AccessListID = &id
	}
	if c.BasicAuth != nil && host.Type != "l4" {
		var id int64
		if groups, err := h.db.ListBasicAuthGroups(); err == nil {
			for _, x := range groups {
				if strings.EqualFold(x.Name, c.BasicAuth.Name) {
					id = x.ID
				}
			}
		}
		if id == 0 {
			g := *c.BasicAuth
			g.Users = append([]models.BasicAuthUser{}, c.BasicAuth.Users...)
			src := g // existing hashes are kept as they are
			if err := h.prepareGroup(&g, &src); err != nil {
				return fmt.Errorf("basic auth group %s: %v", g.Name, err)
			}
			var err error
			if id, err = h.db.CreateBasicAuthGroup(&g); err != nil {
				return err
			}
			h.auditLog(r, "basic_auth_group_create", "Created basic auth group (import): "+g.Name)
		}
		host.BasicAuthGroupID = &id
	}
	return nil
}
