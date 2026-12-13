package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// HostBundleFormat identifies a portable host export file.
const HostBundleFormat = "cmddy-host"

// legacyHostBundleFormat is the format name of exports made before the rename.
const legacyHostBundleFormat = "caddy-commander-host"

// hostBundle is a complete, portable host configuration: the host itself, its routes,
// custom Caddyfile blocks, and the shared forward-auth providers and basic-auth groups
// it uses (matched by name on import).
type hostBundle struct {
	Format        string                       `json:"format"`
	Version       int                          `json:"version"`
	ExportedAt    time.Time                    `json:"exported_at"`
	Host          models.Host                  `json:"host"`
	Routes        []models.Route               `json:"routes"`
	CustomBlocks  []models.CustomBlock         `json:"custom_blocks"`
	ForwardAuth   []models.ForwardAuthProvider `json:"forward_auth_providers"`
	BasicAuth     []models.BasicAuthGroup      `json:"basic_auth_groups"`
	BasicAuthFile map[string]string            `json:"basic_auth_files,omitempty"` // file name -> content
	AccessLists   []models.AccessList          `json:"access_lists,omitempty"`
}

func (h *Handler) buildHostBundle(host *models.Host) (*hostBundle, error) {
	b := &hostBundle{Format: HostBundleFormat, Version: 1, ExportedAt: time.Now().UTC(), Host: *host}
	b.Host.ClientAuth = h.exportClientAuth(host.ClientAuth)
	routes, err := h.db.ListRoutesByHost(host.ID)
	if err != nil {
		return nil, err
	}
	b.Routes = routes
	if blocks, err := h.db.GetCustomBlocksByHost(host.ID); err == nil {
		b.CustomBlocks = blocks
	}
	if host.AccessListID != nil {
		if al, err := h.db.GetAccessList(*host.AccessListID); err == nil {
			b.AccessLists = append(b.AccessLists, *al)
		}
	}
	faIDs := map[int64]bool{}
	if host.ForwardAuthID != nil {
		faIDs[*host.ForwardAuthID] = true
	}
	for _, rt := range routes {
		if rt.ForwardAuthID != nil {
			faIDs[*rt.ForwardAuthID] = true
		}
		if rt.Access.ForwardAuthID != nil {
			faIDs[*rt.Access.ForwardAuthID] = true
		}
	}
	for id := range faIDs {
		if fa, err := h.db.GetForwardAuth(id); err == nil && fa != nil {
			b.ForwardAuth = append(b.ForwardAuth, *fa)
		}
	}
	if host.BasicAuthGroupID != nil {
		if g, err := h.db.GetBasicAuthGroup(*host.BasicAuthGroupID); err == nil && g != nil {
			for i := range g.Users {
				g.Users[i].Password = ""
			}
			if g.SourceType == "file" && g.FileName != "" {
				if p := h.generator.BasicAuthFilePath(g.FileName); p != "" {
					if data, err := os.ReadFile(p); err == nil {
						b.BasicAuthFile = map[string]string{g.FileName: string(data)}
					}
				}
			}
			b.BasicAuth = append(b.BasicAuth, *g)
		}
	}
	return b, nil
}

// handleHostBundle downloads one host as a portable .json file.
func (h *Handler) handleHostBundle(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostForEdit(w, r, id)
	if !ok {
		return
	}
	b, err := h.buildHostBundle(host)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	data, _ := json.MarshalIndent(b, "", "  ")
	h.auditLog(r, "host_export", fmt.Sprintf("Exported host configuration for %s", host.Name))
	sendDownload(w, slugify(host.Name)+".host.json", "application/json", data)
}

func sameForwardAuth(a, b models.ForwardAuthProvider) bool {
	return a.URL == b.URL && a.AuthPath == b.AuthPath && a.TrustHeaders == b.TrustHeaders
}

func sameBasicAuth(a, b models.BasicAuthGroup) bool {
	if a.SourceType != b.SourceType || a.FileName != b.FileName || len(a.Users) != len(b.Users) {
		return false
	}
	for i := range a.Users {
		if a.Users[i].Username != b.Users[i].Username || a.Users[i].PasswordHash != b.Users[i].PasswordHash {
			return false
		}
	}
	return true
}

// uniqueName returns name, or name with " (imported N)" when taken.
func uniqueName(name string, taken func(string) bool) string {
	if !taken(name) {
		return name
	}
	for i := 1; ; i++ {
		n := name + " (imported)"
		if i > 1 {
			n = fmt.Sprintf("%s (imported %d)", name, i)
		}
		if !taken(n) {
			return n
		}
	}
}

type importResult struct {
	Host     *models.Host `json:"host"`
	Warnings []string     `json:"warnings"`
}

// importBundle creates a new host from a bundle. Shared providers/groups are reused when an
// identical one with the same name exists, otherwise created (editors) under a unique name.
func (h *Handler) importBundle(r *http.Request, b *hostBundle) (*importResult, error) {
	if b.Format != HostBundleFormat && b.Format != legacyHostBundleFormat {
		return nil, fmt.Errorf("not a CMDdy host export file")
	}
	if b.Version > 1 {
		return nil, fmt.Errorf("this export was made by a newer CMDdy (format version %d)", b.Version)
	}
	res := &importResult{}
	editor := canEditGlobalReq(r)
	host := b.Host
	oldHostID := host.ID
	host.ID = 0
	host.Pending = true
	host.ClientAuth = h.importClientAuth(host.ClientAuth)
	if host.Type == models.HostTypeStatus {
		return nil, fmt.Errorf("%s: the status page host isn't imported; enable Monitoring & Alerts > Status Page instead", host.Name)
	}
	if host.Type == models.HostTypePortal {
		return nil, fmt.Errorf("%s: sign-in portal hosts aren't imported; add the portal under Access Control instead", host.Name)
	}
	if err := firstErr(normalizeHost(&host), h.checkHostRefs(&host), h.importCodeErr(r, &host, b.Routes)); err != nil {
		return nil, fmt.Errorf("%s: %w", host.Name, err)
	}
	if len(b.CustomBlocks) > 0 && !h.isAdminReq(r) {
		return nil, fmt.Errorf("%s: %w", host.Name, errCodeAdminOnly)
	}
	if !h.canEditHost(r, &host) {
		return nil, fmt.Errorf("%s: you cannot create hosts with security tag %q", host.Name, host.SecurityTag)
	}

	// Forward-auth providers: old id -> new id.
	faMap := map[int64]int64{}
	existingFA, _ := h.db.ListForwardAuths()
	for _, fa := range b.ForwardAuth {
		var found *models.ForwardAuthProvider
		for i := range existingFA {
			if strings.EqualFold(existingFA[i].Name, fa.Name) {
				found = &existingFA[i]
				break
			}
		}
		if found != nil && sameForwardAuth(*found, fa) {
			faMap[fa.ID] = found.ID
			continue
		}
		if !editor {
			res.Warnings = append(res.Warnings, fmt.Sprintf("forward auth provider %q was not created (needs editor rights); it was removed from the imported host", fa.Name))
			continue
		}
		nfa := fa
		nfa.ID = 0
		nfa.Name = uniqueName(fa.Name, func(n string) bool {
			for _, e := range existingFA {
				if strings.EqualFold(e.Name, n) {
					return true
				}
			}
			return false
		})
		if err := normalizeForwardAuth(&nfa); err != nil {
			return nil, fmt.Errorf("forward auth provider %q: %w", fa.Name, err)
		}
		id, err := h.db.CreateForwardAuth(&nfa)
		if err != nil {
			return nil, fmt.Errorf("create forward auth provider %q: %w", fa.Name, err)
		}
		nfa.ID = id
		existingFA = append(existingFA, nfa)
		faMap[fa.ID] = id
		if nfa.Name != fa.Name {
			res.Warnings = append(res.Warnings, fmt.Sprintf("forward auth provider %q differs from the existing one with that name, so it was added as %q", fa.Name, nfa.Name))
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("forward auth provider %q was added", nfa.Name))
		}
	}
	mapFA := func(p *int64) *int64 {
		if p == nil {
			return nil
		}
		if n, ok := faMap[*p]; ok {
			return &n
		}
		return nil
	}

	// Basic-auth group.
	baMap := map[int64]int64{}
	existingBA, _ := h.db.ListBasicAuthGroups()
	for _, g := range b.BasicAuth {
		var found *models.BasicAuthGroup
		for i := range existingBA {
			if strings.EqualFold(existingBA[i].Name, g.Name) {
				found = &existingBA[i]
				break
			}
		}
		if found != nil && sameBasicAuth(*found, g) {
			baMap[g.ID] = found.ID
			continue
		}
		if !editor {
			res.Warnings = append(res.Warnings, fmt.Sprintf("basic auth group %q was not created (needs editor rights); it was removed from the imported host", g.Name))
			continue
		}
		ng := g
		ng.ID = 0
		ng.Name = uniqueName(g.Name, func(n string) bool {
			for _, e := range existingBA {
				if strings.EqualFold(e.Name, n) {
					return true
				}
			}
			return false
		})
		if ng.SourceType == "file" && ng.FileName != "" {
			content, has := b.BasicAuthFile[g.FileName]
			p := h.generator.BasicAuthFilePath(ng.FileName)
			if p == "" {
				return nil, fmt.Errorf("basic auth group %q has an invalid file name", g.Name)
			}
			if cur, err := os.ReadFile(p); err == nil {
				if has && string(cur) != content {
					// Never overwrite an existing password file; write a new one instead.
					base := strings.TrimSuffix(ng.FileName, ".basicauth")
					for i := 1; ; i++ {
						cand := fmt.Sprintf("%s-imported%d.basicauth", base, i)
						if _, err := os.Stat(h.generator.BasicAuthFilePath(cand)); os.IsNotExist(err) {
							ng.FileName = cand
							break
						}
					}
					res.Warnings = append(res.Warnings, fmt.Sprintf("password file %s already exists with different users, so the imported one was saved as %s", g.FileName, ng.FileName))
					if err := h.writeBasicAuthFile(ng.FileName, content); err != nil {
						return nil, err
					}
				}
			} else if has {
				if err := h.writeBasicAuthFile(ng.FileName, content); err != nil {
					return nil, err
				}
			} else {
				res.Warnings = append(res.Warnings, fmt.Sprintf("password file %s was not in the export; create it under Basic Auth", g.FileName))
			}
		}
		id, err := h.db.CreateBasicAuthGroup(&ng)
		if err != nil {
			return nil, fmt.Errorf("create basic auth group %q: %w", g.Name, err)
		}
		ng.ID = id
		existingBA = append(existingBA, ng)
		baMap[g.ID] = id
		res.Warnings = append(res.Warnings, fmt.Sprintf("basic auth group %q was added", ng.Name))
	}

	oldHostAL := host.AccessListID
	// IP access list: reuse an identical list with the same name, otherwise add it.
	if host.AccessListID != nil {
		old := *host.AccessListID
		host.AccessListID = nil
		for _, al := range b.AccessLists {
			if al.ID != old {
				continue
			}
			lists, _ := h.db.ListAccessLists()
			for _, x := range lists {
				aj, _ := json.Marshal(x.Rules)
				bj, _ := json.Marshal(al.Rules)
				if strings.EqualFold(x.Name, al.Name) && string(aj) == string(bj) && x.DefaultAction == al.DefaultAction && x.DenyAction == al.DenyAction && x.UseClientIP == al.UseClientIP {
					id := x.ID
					host.AccessListID = &id
				}
			}
			if host.AccessListID == nil {
				if !editor {
					res.Warnings = append(res.Warnings, fmt.Sprintf("IP access list %q is not on this server and only editors can add it; the host has no access list", al.Name))
					break
				}
				nl := al
				nl.Name = uniqueName(al.Name, func(n string) bool {
					for _, x := range lists {
						if strings.EqualFold(x.Name, n) {
							return true
						}
					}
					return false
				})
				if err := validateAccessList(&nl); err != nil {
					return nil, fmt.Errorf("access list %q: %w", al.Name, err)
				}
				id, err := h.db.CreateAccessList(&nl)
				if err != nil {
					return nil, fmt.Errorf("create access list %q: %w", al.Name, err)
				}
				host.AccessListID = &id
				res.Warnings = append(res.Warnings, fmt.Sprintf("IP access list %q was added", nl.Name))
			}
		}
	}
	// caddy-security policies are server-wide; keep the link only if that policy exists here.
	if host.SecurityPolicyID != nil && h.db.GetSecurityConfig().Policy(*host.SecurityPolicyID) == nil {
		host.SecurityPolicyID = nil
		res.Warnings = append(res.Warnings, "the caddy-security policy this host used is not on this server; choose one in the host's sign-in settings")
	}

	host.ForwardAuthID = mapFA(host.ForwardAuthID)
	if host.BasicAuthGroupID != nil {
		if n, ok := baMap[*host.BasicAuthGroupID]; ok {
			host.BasicAuthGroupID = &n
		} else {
			host.BasicAuthGroupID = nil
		}
	}

	// Name and address conflicts with existing hosts.
	hosts, _ := h.db.ListHosts()
	host.Name = uniqueName(host.Name, func(n string) bool {
		for _, x := range hosts {
			if strings.EqualFold(x.Name, n) {
				return true
			}
		}
		return false
	})
	sortMax := 0
	for _, x := range hosts {
		if x.SortOrder >= sortMax {
			sortMax = x.SortOrder + 1
		}
	}
	host.SortOrder = sortMax
	if host.Enabled && host.Type != "l4" {
		mine := map[string]bool{}
		for _, n := range models.SplitList(host.Hostnames) {
			mine[strings.ToLower(n)] = true
		}
	outer:
		for _, x := range hosts {
			if !x.Enabled || x.Type == "l4" {
				continue
			}
			for _, n := range models.SplitList(x.Hostnames) {
				if mine[strings.ToLower(n)] {
					host.Enabled = false
					res.Warnings = append(res.Warnings, fmt.Sprintf("%s is already served by host %q, so the imported host was added disabled", n, x.Name))
					break outer
				}
			}
		}
	}
	if host.TLSMode == "custom" {
		if _, err := os.Stat(host.TLSCertFile); err != nil {
			res.Warnings = append(res.Warnings, "the custom TLS certificate files are not on this machine; copy them over or change the TLS mode")
		}
	}

	newID, err := h.db.CreateHost(&host)
	if err != nil {
		return nil, err
	}
	routeMap := map[int64]int64{}
	for _, rt := range b.Routes {
		old := rt.ID
		rt.ID = 0
		rt.HostID = newID
		rt.ForwardAuthID = mapFA(rt.ForwardAuthID)
		if rt.AccessOverride {
			// A route's own access rules must come over whole: a rule that can't be
			// mapped to this server turns the route off instead of leaving it open.
			lost := ""
			a := &rt.Access
			a.ForwardAuthID = mapFA(a.ForwardAuthID)
			if a.BasicAuthGroupID != nil {
				if n, ok := baMap[*a.BasicAuthGroupID]; ok {
					a.BasicAuthGroupID = &n
				} else {
					a.BasicAuthGroupID, lost = nil, "basic auth group"
				}
			}
			if a.AccessListID != nil {
				if oldHostAL != nil && *a.AccessListID == *oldHostAL && host.AccessListID != nil {
					a.AccessListID = host.AccessListID
				} else {
					a.AccessListID, lost = nil, "IP access list"
				}
			}
			if a.SecurityPolicyID != nil && h.db.GetSecurityConfig().Policy(*a.SecurityPolicyID) == nil {
				a.SecurityPolicyID, lost = nil, "caddy-security policy"
			}
			if lost != "" && !rt.Disabled {
				rt.Disabled = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("route %s was turned off: its own %s is not on this server; check its Access Control tab", rt.PathMatcher, lost))
			}
		}
		if err := firstErr(validateRouteText(&rt), h.checkRouteRefs(&rt), normalizeRouteAccess(&rt)); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("route %s was not imported: %v", rt.PathMatcher, err))
			continue
		}
		id, err := h.db.CreateRoute(&rt)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("route %s could not be imported: %v", rt.PathMatcher, err))
			continue
		}
		routeMap[old] = id
	}
	for _, cb := range b.CustomBlocks {
		if cb.HostID != 0 && oldHostID != 0 && cb.HostID != oldHostID {
			continue
		}
		cb.ID = 0
		cb.HostID = newID
		cb.AnchorRef = fmt.Sprintf("cb_%d_%d", newID, time.Now().UnixNano())
		if cb.RouteID != nil {
			n, ok := routeMap[*cb.RouteID]
			if !ok {
				continue
			}
			cb.RouteID = &n
		}
		if err := h.checkCustomBlock(newID, cb.RouteID, cb.LineIndex, cb.Content); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("a custom block was not imported: %v", err))
			continue
		}
		if _, err := h.db.CreateCustomBlock(&cb); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("a custom block could not be imported: %v", err))
		}
	}
	res.Host, _ = h.db.GetHost(newID)
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
	return res, nil
}

// handleHostImport accepts one exported host, an array of them, or {"hosts": [...]}.
func (h *Handler) handleHostImport(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 20<<20))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "could not read the upload")
		return
	}
	var bundles []hostBundle
	trim := strings.TrimSpace(string(body))
	switch {
	case strings.HasPrefix(trim, "["):
		err = json.Unmarshal(body, &bundles)
	default:
		var wrap struct {
			Hosts []hostBundle `json:"hosts"`
		}
		if err = json.Unmarshal(body, &wrap); err == nil && len(wrap.Hosts) > 0 {
			bundles = wrap.Hosts
		} else {
			var one hostBundle
			if err = json.Unmarshal(body, &one); err == nil {
				bundles = []hostBundle{one}
			}
		}
	}
	if err != nil || len(bundles) == 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "this is not a valid host export file")
		return
	}
	var results []*importResult
	for i := range bundles {
		res, err := h.importBundle(r, &bundles[i])
		if err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
		h.auditLog(r, "host_import", fmt.Sprintf("Imported host %s (%s)", res.Host.Name, res.Host.Hostnames))
		results = append(results, res)
	}
	middleware.JSONResponse(w, http.StatusCreated, map[string]interface{}{"imported": results})
}

// firstErr returns the first non-nil error.
func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
