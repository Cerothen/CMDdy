package handlers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Cerothen/CMDdy/internal/blocklist"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// ========== IP access lists ==========

func (h *Handler) handleListAccessLists(w http.ResponseWriter, r *http.Request) {
	lists, err := h.db.ListAccessLists()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if lists == nil {
		lists = []models.AccessList{}
	}
	out := make([]accessListView, 0, len(lists))
	for _, a := range lists {
		out = append(out, h.accessListView(a))
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

// accessListView adds the download state of each list URL.
type accessListView struct {
	models.AccessList
	Sources []blocklist.Status `json:"sources"`
}

func (h *Handler) accessListView(a models.AccessList) accessListView {
	v := accessListView{AccessList: a, Sources: []blocklist.Status{}}
	for _, u := range accessListURLs(&a) {
		v.Sources = append(v.Sources, h.blocklists.Get(u.url))
	}
	return v
}

// accessListSaved is a saved list plus download problems of new list URLs.
type accessListSaved struct {
	accessListView
	Warnings []string `json:"warnings,omitempty"`
}

type listURL struct {
	url   string
	every time.Duration
}

func accessListURLs(a *models.AccessList) []listURL {
	var out []listURL
	for _, r := range a.Rules {
		if r.Type != "url" {
			continue
		}
		every := time.Duration(r.RefreshHours) * time.Hour
		for _, u := range strings.Split(r.Value, "\n") {
			if u = strings.TrimSpace(u); u != "" {
				out = append(out, listURL{u, every})
			}
		}
	}
	return out
}

// fetchNewListURLs downloads list URLs that have no local copy yet (so a new source works
// straight away) and returns the errors as warnings: the list is saved either way.
func (h *Handler) fetchNewListURLs(r *http.Request, a *models.AccessList) []string {
	var warn []string
	for _, u := range accessListURLs(a) {
		if h.blocklists.Get(u.url).Cached {
			continue
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		if _, _, err := h.blocklists.Refresh(ctx, u.url); err != nil {
			warn = append(warn, u.url+": "+err.Error())
		}
		cancel()
	}
	return warn
}

// POST /api/access-lists/{id}/refresh downloads the list's URLs now.
func (h *Handler) handleRefreshAccessList(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	a, err := h.db.GetAccessList(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "access list not found")
		return
	}
	changed := false
	for _, u := range accessListURLs(a) {
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		_, c, _ := h.blocklists.Refresh(ctx, u.url)
		cancel()
		changed = changed || c
	}
	if changed {
		h.markListsChanged()
	}
	middleware.JSONResponse(w, http.StatusOK, h.accessListView(*a))
}

// runBlocklistRefresh downloads list URLs again when their interval has passed. A changed
// list is picked up by the list file watcher (runAutoApplyWatch), which reloads Caddy.
func (h *Handler) runBlocklistRefresh(stop <-chan struct{}) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		h.refreshDueBlocklists(context.Background(), time.Now())
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

func (h *Handler) refreshDueBlocklists(ctx context.Context, now time.Time) (refreshed int) {
	lists, err := h.db.ListAccessLists()
	if err != nil {
		return 0
	}
	done := map[string]bool{}
	for i := range lists {
		for _, u := range accessListURLs(&lists[i]) {
			if done[u.url] || !h.blocklists.Due(u.url, u.every, now) {
				continue
			}
			done[u.url] = true
			c, cancel := context.WithTimeout(ctx, 3*time.Minute)
			if _, _, err := h.blocklists.Refresh(c, u.url); err != nil {
				log.Printf("IP list %s: %v (keeping the previous copy)", u.url, err)
			}
			cancel()
			refreshed++
		}
	}
	return refreshed
}

// markListsChanged flags the configuration as needing an apply when a list changed while
// no host uses it through the watcher (for example on a route).
func (h *Handler) markListsChanged() { _ = h.db.SetPendingReload(true) }

func validateAccessList(a *models.AccessList) error {
	a.Normalize()
	if a.Name == "" {
		return fmt.Errorf("name is required")
	}
	for i, r := range a.Rules {
		if r.Type == "ip" {
			for _, v := range strings.Split(r.Value, "\n") {
				if !validIPToken(v) {
					return fmt.Errorf("rule %d: %q is not an IP address or CIDR range", i+1, v)
				}
			}
		}
		if r.Type == "url" {
			for _, v := range strings.Split(r.Value, "\n") {
				if err := blocklist.ValidURL(v); err != nil {
					return fmt.Errorf("rule %d: %v", i+1, err)
				}
			}
		}
		if r.Type == "host" {
			for _, v := range strings.Split(r.Value, "\n") {
				if strings.ContainsAny(v, " \t{}\"") || singleToken("hostname", v) != nil {
					return fmt.Errorf("rule %d: %q is not a hostname", i+1, v)
				}
			}
		}
	}
	return nil
}

func (h *Handler) handleCreateAccessList(w http.ResponseWriter, r *http.Request) {
	var a models.AccessList
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validateAccessList(&a); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := h.db.CreateAccessList(&a)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.ID = id
	h.auditLog(r, "access_list_create", "Created IP access list: "+a.Name)
	warn := h.fetchNewListURLs(r, &a)
	middleware.JSONResponse(w, http.StatusCreated, accessListSaved{h.accessListView(a), warn})
}

func (h *Handler) handleUpdateAccessList(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := h.db.GetAccessList(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "access list not found")
		return
	}
	a := *existing
	a.Rules = nil
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	a.ID = id
	if err := validateAccessList(&a); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.db.UpdateAccessList(&a); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "access_list_update", "Updated IP access list: "+a.Name)
	warn := h.fetchNewListURLs(r, &a)
	middleware.JSONResponse(w, http.StatusOK, accessListSaved{h.accessListView(a), warn})
}

func (h *Handler) handleDeleteAccessList(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	a, err := h.db.GetAccessList(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "access list not found")
		return
	}
	if err := h.db.DeleteAccessList(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "access_list_delete", "Deleted IP access list: "+a.Name)
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleAccessListFromHost turns a host's inline client IP restrictions into an access list
// and links the host to it (the inline options are cleared so they are not applied twice).
func (h *Handler) handleAccessListFromHost(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostSection(w, r, id, "access")
	if !ok {
		return
	}
	a := models.AccessList{Name: host.Name + " IP rules", DefaultAction: "allow", DenyAction: "403"}
	keepLAN := false
	if host.LANOnly {
		a.Rules = append(a.Rules, models.AccessRule{Action: "allow", Type: "lan", Comment: "was: LAN only"})
		a.DefaultAction = "deny"
	}
	if host.IPMatchType != "" && strings.TrimSpace(host.IPMatchValues) != "" {
		typ := "ip"
		val := host.IPMatchValues
		if host.IPMatchType == "remote_ip_list" {
			typ = "file"
			val = strings.Join(strings.FieldsFunc(val, func(c rune) bool { return c == '\n' || c == ',' }), "\n")
		}
		if host.IPMatchNot {
			a.Rules = append(a.Rules, models.AccessRule{Action: "deny", Type: typ, Value: val, Comment: "was: block listed IPs"})
			if host.LANOnly {
				// Listed addresses are denied first, then LAN clients are allowed.
				a.Rules[0], a.Rules[len(a.Rules)-1] = a.Rules[len(a.Rules)-1], a.Rules[0]
			}
		} else {
			if host.LANOnly {
				// "LAN only" AND "only these IPs": keep LAN only on the host so both still apply.
				a.Rules = nil
				keepLAN = true
			}
			a.Rules = append(a.Rules, models.AccessRule{Action: "allow", Type: typ, Value: val, Comment: "was: only allow listed IPs"})
			a.DefaultAction = "deny"
		}
	}
	if len(a.Rules) == 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "this host has no client IP restrictions to convert")
		return
	}
	if err := validateAccessList(&a); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	lid, err := h.db.CreateAccessList(&a)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	host.AccessListID = &lid
	host.LANOnly = keepLAN
	host.IPMatchType = ""
	host.IPMatchValues = ""
	host.IPMatchNot = false
	if err := h.db.UpdateHost(host); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = h.db.MarkHostPending(host.ID)
	a.ID = lid
	h.auditLog(r, "access_list_create", fmt.Sprintf("Converted the IP rules of host %s into access list %s", host.Name, a.Name))
	middleware.JSONResponse(w, http.StatusCreated, a)
}

// ========== rate limits ==========

func normalizeZones(zs []models.RateLimitZone) ([]models.RateLimitZone, error) {
	out := []models.RateLimitZone{}
	seen := map[string]bool{}
	for i, z := range zs {
		z.Name = strings.TrimSpace(z.Name)
		if z.Name == "" {
			z.Name = fmt.Sprintf("zone%d", i+1)
		}
		key := strings.ToLower(z.Name)
		if seen[key] {
			return nil, fmt.Errorf("zone name %q is used twice", z.Name)
		}
		seen[key] = true
		if z.Events <= 0 || z.WindowSec <= 0 {
			return nil, fmt.Errorf("zone %q needs a number of requests and a time window above 0", z.Name)
		}
		z.Key = strings.TrimSpace(z.Key)
		if err := singleToken("zone name", z.Name); err != nil {
			return nil, err
		}
		if err := singleToken("zone key", z.Key); err != nil {
			return nil, err
		}
		for _, v := range strings.Fields(z.Paths + " " + z.Methods) {
			if err := singleToken("zone "+z.Name+" path or method", v); err != nil {
				return nil, err
			}
		}
		out = append(out, z)
	}
	return out, nil
}

func (h *Handler) handleGetRateLimit(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.db.GetRateLimitSettings())
}

func (h *Handler) handleSaveRateLimit(w http.ResponseWriter, r *http.Request) {
	var s models.RateLimitSettings
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	zs, err := normalizeZones(s.Zones)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Zones = zs
	if s.JitterPercent < 0 || s.JitterPercent > 100 {
		s.JitterPercent = 0
	}
	if s.SweepIntervalSec < 0 {
		s.SweepIntervalSec = 0
	}
	if err := h.db.SaveRateLimitSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = h.db.MarkAllHostsPending()
	h.auditLog(r, "ratelimit_update", fmt.Sprintf("Updated global rate limits (%d zones)", len(s.Zones)))
	middleware.JSONResponse(w, http.StatusOK, s)
}

// ========== caddy-security ==========

func randomKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func maskSecurity(c models.SecurityConfig) models.SecurityConfig {
	out := c
	out.Portals = make([]models.SecurityPortal, len(c.Portals))
	for i, p := range c.Portals {
		p.Providers = append([]models.SecurityIdP{}, p.Providers...)
		for j := range p.Providers {
			if p.Providers[j].ClientSecret != "" {
				p.Providers[j].ClientSecret = secretMask
			}
		}
		if p.SigningKey != "" {
			p.SigningKey = secretMask
		}
		out.Portals[i] = p
	}
	if out.Policies == nil {
		out.Policies = []models.SecurityPolicy{}
	}
	return out
}

func (h *Handler) handleGetSecurity(w http.ResponseWriter, r *http.Request) {
	c := h.db.GetSecurityConfig()
	if c.Portals == nil {
		c.Portals = []models.SecurityPortal{}
	}
	resp := map[string]interface{}{"config": maskSecurity(c), "users_file": h.generator.SecurityUsersFile()}
	usage := map[int64]int{}
	if hosts, err := h.db.ListHosts(); err == nil {
		for _, hst := range hosts {
			if hst.SecurityPolicyID != nil {
				usage[*hst.SecurityPolicyID]++
			}
		}
	}
	resp["policy_hosts"] = usage
	reach := map[int64]caddyfile.PortalReach{}
	for _, p := range c.Portals {
		reach[p.ID] = h.generator.PortalReach(c, p)
	}
	resp["portal_reach"] = reach
	middleware.JSONResponse(w, http.StatusOK, resp)
}

var hostnameOK = func(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t/{}\"*:")
}

func (h *Handler) handleSaveSecurity(w http.ResponseWriter, r *http.Request) {
	var in models.SecurityConfig
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := checkSecurityText(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	old := h.db.GetSecurityConfig()
	var maxPortal, maxPolicy int64
	for _, p := range old.Portals {
		maxPortal = max(maxPortal, p.ID)
	}
	for _, p := range old.Policies {
		maxPolicy = max(maxPolicy, p.ID)
	}
	names := map[string]bool{}
	portalHosts := map[string]bool{}
	for i := range in.Portals {
		p := &in.Portals[i]
		p.Name = strings.TrimSpace(p.Name)
		p.Hostname = strings.ToLower(strings.TrimSpace(p.Hostname))
		if p.Name == "" {
			middleware.ErrorResponse(w, http.StatusBadRequest, "every portal needs a name")
			return
		}
		if !hostnameOK(p.Hostname) {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("portal %q needs a hostname such as auth.example.com", p.Name))
			return
		}
		if portalHosts[p.Hostname] {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("two portals use %s; each portal needs its own hostname", p.Hostname))
			return
		}
		prev := old.Portal(p.ID)
		if p.ID <= 0 || prev == nil {
			maxPortal++
			p.ID = maxPortal
			prev = nil
		}
		if p.SigningKey == secretMask || p.SigningKey == "" {
			if prev != nil && prev.SigningKey != "" {
				p.SigningKey = prev.SigningKey
			} else {
				p.SigningKey = randomKey()
			}
		}
		for j := range p.Providers {
			idp := &p.Providers[j]
			idp.Name = strings.TrimSpace(idp.Name)
			if idp.Name == "" {
				idp.Name = fmt.Sprintf("provider%d", j+1)
			}
			if names[fmt.Sprintf("%d/%s", p.ID, strings.ToLower(idp.Name))] {
				middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("portal %q has two providers named %q", p.Name, idp.Name))
				return
			}
			names[fmt.Sprintf("%d/%s", p.ID, strings.ToLower(idp.Name))] = true
			if idp.ClientSecret == secretMask && prev != nil {
				idp.ClientSecret = ""
				for _, o := range prev.Providers {
					if strings.EqualFold(o.Name, idp.Name) {
						idp.ClientSecret = o.ClientSecret
					}
				}
			}
		}
		if !p.LocalStore && len(p.Providers) == 0 {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("portal %q needs local accounts or at least one identity provider", p.Name))
			return
		}
	}
	for i := range in.Policies {
		pol := &in.Policies[i]
		pol.Name = strings.TrimSpace(pol.Name)
		if pol.Name == "" {
			middleware.ErrorResponse(w, http.StatusBadRequest, "every policy needs a name")
			return
		}
		if in.Portal(pol.PortalID) == nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("policy %q needs a portal", pol.Name))
			return
		}
		if pol.ID <= 0 || old.Policy(pol.ID) == nil {
			maxPolicy++
			pol.ID = maxPolicy
		}
	}
	// Hosts that used a removed policy are switched to "no sign-in" and flagged pending.
	if hosts, err := h.db.ListHosts(); err == nil {
		for i := range hosts {
			hst := hosts[i]
			if hst.SecurityPolicyID != nil && in.Policy(*hst.SecurityPolicyID) == nil {
				hst.SecurityPolicyID = nil
				_ = h.db.UpdateHost(&hst)
				_ = h.db.MarkHostPending(hst.ID)
			}
		}
	}
	h.linkPortalHosts(&in, old)
	if err := h.db.SaveSecurityConfig(in); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = h.db.MarkAllHostsPending()
	h.auditLog(r, "security_update", fmt.Sprintf("Updated caddy-security (%d portals, %d policies)", len(in.Portals), len(in.Policies)))
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"config": maskSecurity(in)})
}

// ---- local accounts (caddy-security users.json) ----

type secUserView struct {
	Username string   `json:"username"`
	Email    string   `json:"email"`
	Roles    []string `json:"roles"`
	HasPass  bool     `json:"has_password"`
}

func (h *Handler) readSecUsers() (map[string]interface{}, []interface{}, error) {
	data, err := os.ReadFile(h.generator.SecurityUsersFile())
	if os.IsNotExist(err) {
		return map[string]interface{}{"version": "1.6.0", "revision": 1}, []interface{}{}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("users file is not valid JSON: %w", err)
	}
	users, _ := doc["users"].([]interface{})
	return doc, users, nil
}

func secUserViews(users []interface{}) []secUserView {
	out := []secUserView{}
	for _, u := range users {
		m, _ := u.(map[string]interface{})
		if m == nil {
			continue
		}
		v := secUserView{Username: fmt.Sprint(m["username"]), Roles: []string{}}
		if e, ok := m["email_address"].(map[string]interface{}); ok {
			v.Email = fmt.Sprint(e["address"])
		}
		if ps, ok := m["passwords"].([]interface{}); ok && len(ps) > 0 {
			v.HasPass = true
		}
		if rs, ok := m["roles"].([]interface{}); ok {
			for _, r := range rs {
				if rm, ok := r.(map[string]interface{}); ok {
					v.Roles = append(v.Roles, fmt.Sprintf("%v/%v", rm["organization"], rm["name"]))
				}
			}
		}
		out = append(out, v)
	}
	return out
}

func (h *Handler) handleListSecUsers(w http.ResponseWriter, r *http.Request) {
	_, users, err := h.readSecUsers()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"users": secUserViews(users), "file": h.generator.SecurityUsersFile()})
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

// handleSaveSecUser adds a local account or changes its password, email or roles.
func (h *Handler) handleSaveSecUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string   `json:"username"`
		Email    string   `json:"email"`
		Password string   `json:"password"`
		Roles    []string `json:"roles"`
		Delete   bool     `json:"delete"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	in.Username = strings.ToLower(strings.TrimSpace(in.Username))
	if len(in.Username) < 3 || strings.ContainsAny(in.Username, " \t@/") {
		middleware.ErrorResponse(w, http.StatusBadRequest, "user names need 3 or more letters or digits and no spaces")
		return
	}
	doc, users, err := h.readSecUsers()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	idx := -1
	for i, u := range users {
		if m, ok := u.(map[string]interface{}); ok && strings.EqualFold(fmt.Sprint(m["username"]), in.Username) {
			idx = i
		}
	}
	if in.Delete {
		if idx < 0 {
			middleware.ErrorResponse(w, http.StatusNotFound, "no such account")
			return
		}
		users = append(users[:idx], users[idx+1:]...)
	} else {
		var m map[string]interface{}
		if idx >= 0 {
			m = users[idx].(map[string]interface{})
		} else {
			if len(in.Password) < 8 {
				middleware.ErrorResponse(w, http.StatusBadRequest, "new accounts need a password of 8 or more characters")
				return
			}
			m = map[string]interface{}{"id": newUUID(), "username": in.Username, "created": now}
			users = append(users, m)
		}
		if in.Email = strings.TrimSpace(in.Email); in.Email != "" || idx < 0 {
			if in.Email == "" {
				in.Email = in.Username + "@localdomain.local"
			}
			dom := in.Email[strings.LastIndex(in.Email, "@")+1:]
			ea := map[string]interface{}{"address": in.Email, "domain": dom}
			m["email_address"] = ea
			m["email_addresses"] = []interface{}{ea}
		}
		if in.Password != "" {
			if len(in.Password) < 8 {
				middleware.ErrorResponse(w, http.StatusBadRequest, "passwords need 8 or more characters")
				return
			}
			hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), 10)
			if err != nil {
				middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
				return
			}
			m["passwords"] = []interface{}{map[string]interface{}{"purpose": "generic", "algorithm": "bcrypt", "hash": string(hash),
				"cost": 10, "expired_at": "0001-01-01T00:00:00Z", "created_at": now, "disabled_at": "0001-01-01T00:00:00Z"}}
		}
		if in.Roles != nil {
			var roles []interface{}
			for _, rl := range in.Roles {
				rl = strings.TrimSpace(rl)
				if rl == "" {
					continue
				}
				org, name := "authp", rl
				if i := strings.Index(rl, "/"); i > 0 {
					org, name = rl[:i], rl[i+1:]
				}
				roles = append(roles, map[string]interface{}{"name": name, "organization": org})
			}
			if roles == nil {
				roles = []interface{}{}
			}
			m["roles"] = roles
		}
		m["last_modified"] = now
	}
	doc["users"] = users
	rev, _ := doc["revision"].(float64)
	doc["revision"] = int(rev) + 1
	doc["last_modified"] = now
	out, _ := json.MarshalIndent(doc, "", "  ")
	path := h.generator.SecurityUsersFile()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	if prev, err := os.ReadFile(path); err == nil {
		_ = os.WriteFile(path+".bak", prev, 0o600)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	// caddy-security reads the file when it starts, so reload Caddy to pick up the change.
	reloaded := false
	if h.supervisor.Status().Running {
		if err := h.reloadOrRestart(); err == nil {
			reloaded = true
		}
	}
	act := "saved"
	if in.Delete {
		act = "deleted"
	}
	h.auditLog(r, "security_user", fmt.Sprintf("Local sign-in account %s %s", in.Username, act))
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"users": secUserViews(users), "reloaded": reloaded})
}

func validIPToken(v string) bool {
	v = strings.TrimSpace(v)
	if v == "private_ranges" {
		return true
	}
	if net.ParseIP(v) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(v)
	return err == nil
}

// checkSecurityText keeps caddy-security settings from breaking out of the security block.
func checkSecurityText(in *models.SecurityConfig) error {
	snip := func(name, v string) error {
		if err := caddyfile.CheckSnippet(v); err != nil {
			return fmt.Errorf("%s: %v", name, err)
		}
		return nil
	}
	if err := snip("extra global lines", in.Extra); err != nil {
		return err
	}
	for _, p := range in.Portals {
		for name, v := range map[string]string{"cookie domain": p.CookieDomain, "user role": p.UserRole} {
			if err := singleToken(name, v); err != nil {
				return err
			}
		}
		if err := tokensOf("admin emails", p.AdminEmails); err != nil {
			return err
		}
		if err := snip("portal extra lines", p.Extra); err != nil {
			return err
		}
		for _, idp := range p.Providers {
			for name, v := range map[string]string{"provider realm": idp.Realm, "client id": idp.ClientID, "metadata URL": idp.MetadataURL,
				"base auth URL": idp.BaseAuthURL, "domain": idp.DomainName, "driver": idp.Driver} {
				if err := singleToken(name, v); err != nil {
					return err
				}
			}
			if err := singleLine("client secret", idp.ClientSecret); err != nil {
				return err
			}
			if err := tokensOf("scopes", idp.Scopes); err != nil {
				return err
			}
			if err := snip("provider extra lines", idp.Extra); err != nil {
				return err
			}
		}
	}
	for _, pol := range in.Policies {
		if err := tokensOf("allowed roles", pol.AllowRoles); err != nil {
			return err
		}
		if err := snip("policy extra lines", pol.Extra); err != nil {
			return err
		}
	}
	return nil
}

// normalizeRouteAccess checks and tidies a route's own access control the same way a
// host's is (the values are written into the Caddyfile).
func normalizeRouteAccess(rt *models.Route) error {
	switch rt.RequestLog.Mode {
	case "", "off", "custom":
	default:
		rt.RequestLog.Mode = ""
	}
	if rt.RequestLog.Mode != "custom" {
		rt.RequestLog.Categories = nil
	}
	if !rt.AccessOverride && !rt.ThreatOverride {
		return nil
	}
	a := &rt.Access
	for _, p := range []**int64{&a.ForwardAuthID, &a.BasicAuthGroupID, &a.SecurityPolicyID, &a.AccessListID} {
		if *p != nil && **p <= 0 {
			*p = nil
		}
	}
	if a.ForwardAuthID != nil {
		a.SecurityPolicyID = nil
		a.BasicAuthGroupID = nil
	}
	switch a.RateLimit.Mode {
	case "", "off", "global", "custom", "both":
	default:
		a.RateLimit.Mode = ""
	}
	zs, err := normalizeZones(a.RateLimit.Zones)
	if err != nil {
		return fmt.Errorf("route access control: %v", err)
	}
	a.RateLimit.Zones = zs
	switch strings.ToLower(a.GeoIPMode) {
	case "", "inherit", "none", "whitelist", "allow", "blacklist", "deny":
	default:
		return fmt.Errorf("route access control: unknown GeoIP mode %q", a.GeoIPMode)
	}
	if a.Threat.IgnoreIPs, err = validList("fail2ban whitelist", a.Threat.IgnoreIPs); err != nil {
		return fmt.Errorf("route access control: %v", err)
	}
	if a.Threat.CrowdSecIgnoreIPs, err = validList("CrowdSec whitelist", a.Threat.CrowdSecIgnoreIPs); err != nil {
		return fmt.Errorf("route access control: %v", err)
	}
	if a.Threat.OverridePolicy {
		if err := validPolicy(&a.Threat.Policy); err != nil {
			return fmt.Errorf("route access control: %v", err)
		}
	}
	return nil
}
