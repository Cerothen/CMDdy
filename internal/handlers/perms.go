package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

var featureLabels = map[string]string{
	"dashboard": "the dashboard", "hosts": "Sites & Routes", "access": "Access Control", "threats": "Threat Blocking",
	"tls": "ACME & DNS-01", "certs": "Certificates & TLS", "settings": "Settings", "build": "the Build Center",
	"logs": "Logs", "requests": "Request History", "audit": "the Audit Log", "caddy": "starting, stopping and applying Caddy",
}

// featureFor maps an API path to the feature its permission comes from ("" = always allowed).
func featureFor(path string) string {
	p := strings.TrimPrefix(path, "/api/")
	switch {
	case p == "me" || p == "security-tags" || p == "plugins/capabilities" || p == "status":
		return ""
	case p == "geoip/provinces": // names only, for the pickers of several pages
		return ""
	case strings.HasPrefix(p, "caddy/logs"):
		return "logs"
	case strings.HasPrefix(p, "caddy/binar"):
		return "build"
	case p == "caddy/process":
		return "dashboard"
	case strings.HasPrefix(p, "caddy/"):
		return "caddy"
	case strings.HasPrefix(p, "metrics"), strings.HasPrefix(p, "profiling"), strings.HasPrefix(p, "stats/sites"), strings.HasPrefix(p, "stats/live"), p == "stats", p == "stats/metrics", strings.HasPrefix(p, "dashboard"):
		return "dashboard"
	case strings.HasPrefix(p, "stats/history"), strings.HasPrefix(p, "health/settings"), strings.HasPrefix(p, "health/preview"),
		strings.HasPrefix(p, "notify"), strings.HasPrefix(p, "localdns"), strings.HasPrefix(p, "ddns"), strings.HasPrefix(p, "geoip"), strings.HasPrefix(p, "settings"),
		strings.HasPrefix(p, "snapshots"), strings.HasPrefix(p, "backup"):
		return "settings"
	case strings.HasPrefix(p, "hosts"), strings.HasPrefix(p, "routes"), strings.HasPrefix(p, "templates"), strings.HasPrefix(p, "custom-blocks"),
		strings.HasPrefix(p, "caddyfile"), strings.HasPrefix(p, "health"), p == "test-upstream":
		return "hosts"
	case strings.HasPrefix(p, "forward-auth"), strings.HasPrefix(p, "basic-auth"), strings.HasPrefix(p, "access-lists"), p == "access-usage",
		strings.HasPrefix(p, "ratelimit"), strings.HasPrefix(p, "security"):
		return "access"
	case strings.HasPrefix(p, "requests"):
		return "requests"
	case strings.HasPrefix(p, "tls"), strings.HasPrefix(p, "wildcards"), strings.HasPrefix(p, "dns-providers"):
		return "tls"
	case strings.HasPrefix(p, "certs"), strings.HasPrefix(p, "custom-certs"), strings.HasPrefix(p, "client-certs"):
		return "certs"
	case strings.HasPrefix(p, "plugins"):
		return "build"
	case strings.HasPrefix(p, "threat"):
		return "threats"
	case strings.HasPrefix(p, "audit"):
		return "audit"
	}
	return ""
}

// featureOK checks the feature permission for a request, including the special flags
// (unban-only users may view Threat Blocking, inline basic auth editors may view Access Control).
func (h *Handler) featureOK(r *http.Request, level string) (bool, string) {
	sess := h.session(r)
	f := featureFor(r.URL.Path)
	if sess != nil && !sess.TokenAllows(f, level) {
		return false, f
	}
	if sess == nil || f == "" || sess.Role == "admin" {
		return sess != nil, f
	}
	if h.auth.Can(sess, f, level) {
		return true, f
	}
	if level == "view" && f == "threats" && h.auth.HasFlag(sess, models.FlagUnban) {
		return true, f
	}
	if level == "view" && f == "access" && h.auth.HasFlag(sess, models.FlagBasicAuthInline) && strings.HasPrefix(r.URL.Path, "/api/basic-auth") {
		return true, f
	}
	return false, f
}

func (h *Handler) featureGuard(level string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, f := h.featureOK(r, level); !ok {
			if s := h.session(r); s.Token() && !s.TokenAllows(f, level) {
				middleware.ErrorResponse(w, http.StatusForbidden, fmt.Sprintf("this API token has no %s scope for %s", level, featureLabels[f]))
				return
			}
			middleware.ErrorResponse(w, http.StatusForbidden, fmt.Sprintf("you don't have %s access to %s", level, featureLabels[f]))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// unbanMw lets users with Threat Blocking edit access, or the unban permission, remove bans.
func (h *Handler) unbanMw(next http.HandlerFunc) http.Handler {
	return middleware.AuthRequired(h.auth)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := h.session(r)
		if !h.auth.Can(sess, "threats", "edit") && !h.auth.HasFlag(sess, models.FlagUnban) {
			middleware.ErrorResponse(w, http.StatusForbidden, "you don't have permission to remove bans")
			return
		}
		next(w, r)
	}))
}

// inlineAuthMw lets users with Access Control edit access, or the inline basic auth permission, through.
func (h *Handler) inlineAuthMw(next http.HandlerFunc) http.Handler {
	return middleware.AuthRequired(h.auth)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := h.session(r)
		if !h.auth.Can(sess, "access", "edit") && !h.auth.HasFlag(sess, models.FlagBasicAuthInline) {
			middleware.ErrorResponse(w, http.StatusForbidden, "you don't have permission to change basic auth groups")
			return
		}
		next(w, r)
	}))
}

// ---------- groups API ----------

func (h *Handler) handleListGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := h.db.ListGroups()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if gs == nil {
		gs = []models.UserGroup{}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"groups": gs, "features": models.Features, "sections": models.HostSections})
}

func (h *Handler) handleSaveGroup(w http.ResponseWriter, r *http.Request) {
	var g models.UserGroup
	if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if id, err := h.parseID(r); err == nil {
		g.ID = id
	} else {
		g.ID = 0
	}
	if strings.TrimSpace(g.Name) == "" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "group name is required")
		return
	}
	if err := h.db.SaveGroup(&g); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			err = fmt.Errorf("a group named %q already exists", g.Name)
		}
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = h.db.MarkClientAuthHostsPending()
	h.auditLog(r, "group_save", fmt.Sprintf("Saved user group %s (%d members)", g.Name, len(g.Members)))
	middleware.JSONResponse(w, http.StatusOK, g)
}

func (h *Handler) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := h.db.DeleteGroup(id); err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "group not found")
		return
	}
	_ = h.db.MarkClientAuthHostsPending()
	h.auditLog(r, "group_delete", fmt.Sprintf("Deleted user group %d", id))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ---------- host sections ----------

// hostFieldSections says which host section each JSON field belongs to.
var hostFieldSections = map[string]string{
	"name": "general", "hostnames": "general", "type": "general", "enabled": "general", "port_80": "general", "port_443": "general",
	"custom_ports": "general", "listeners": "general", "upstreams": "general", "load_balance": "general", "dest_scheme": "general", "dest_host": "general", "dest_port": "general", "websocket": "general",
	"proxy_headers": "general", "root_dir": "general", "browse_enabled": "general", "custom_config": "general",
	"strip_prefix": "general", "prepend_prefix": "general",
	"tls_mode": "tls", "tls_protocols": "tls", "tls_on_demand": "tls", "tls_cert_file": "tls", "tls_key_file": "tls", "force_https": "tls", "hsts_enabled": "tls",
	"l4_protocol": "l4", "l4_matcher": "l4",
	"forward_auth_id": "access", "basic_auth_group_id": "access", "security_policy_id": "access", "access_list_id": "access",
	"auth_bypass_paths": "access", "lan_only": "access", "ip_match_type": "access", "ip_match_not": "access", "ip_match_values": "access",
	"geoip_mode": "access", "geoip_countries": "access", "crowdsec_mode": "access", "appsec_mode": "access", "fail2ban_mode": "access", "fail2ban_file": "access",
	"threat": "access", "rate_limit": "access", "waf": "access",
	"health": "health", "maintenance": "health", "request_log": "health",
	"color": "org", "notes": "org", "security_tag": "org", "stats_api": "org",
}

// limitHostUpdate keeps only the changes in sections the user may edit: every other field
// is copied back from the stored host. It returns the sections that were changed but refused.
func limitHostUpdate(existing, updated *models.Host, allowed []string) []string {
	if len(allowed) == 0 {
		return nil
	}
	ok := map[string]bool{}
	for _, s := range allowed {
		ok[s] = true
	}
	var oldM, newM map[string]json.RawMessage
	ob, _ := json.Marshal(existing)
	nb, _ := json.Marshal(updated)
	_ = json.Unmarshal(ob, &oldM)
	_ = json.Unmarshal(nb, &newM)
	refused := map[string]bool{}
	for k, sec := range hostFieldSections {
		if sec == "l4" || strings.HasPrefix(k, "l4_") {
			sec = "l4"
		}
		if ok[sec] {
			continue
		}
		if string(oldM[k]) != string(newM[k]) {
			refused[sec] = true
			newM[k] = oldM[k]
		}
	}
	// L4 matcher fields all start with l4_.
	for k := range newM {
		if strings.HasPrefix(k, "l4_") && !ok["l4"] && string(oldM[k]) != string(newM[k]) {
			refused["l4"] = true
			newM[k] = oldM[k]
		}
	}
	merged, _ := json.Marshal(newM)
	var out models.Host
	if json.Unmarshal(merged, &out) == nil {
		*updated = out
	}
	var list []string
	for _, s := range models.HostSections {
		if refused[s] {
			list = append(list, s)
		}
	}
	return list
}

// stopGuard: stopping Caddy needs the editor role, or Caddy control granted explicitly
// (viewers keep "apply" for the hosts they may edit, but not "stop").
func (h *Handler) stopGuard(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := h.session(r)
		e := h.auth.Effective(sess)
		allowed := sess != nil && (sess.Role == "admin" || (e.Features["caddy"] == "edit" && (sess.Role == "editor" || e.Explicit["caddy"])))
		if !allowed {
			middleware.ErrorResponse(w, http.StatusForbidden, "you don't have permission to stop Caddy")
			return
		}
		next(w, r)
	})
}
