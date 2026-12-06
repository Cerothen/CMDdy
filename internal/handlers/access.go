package handlers

import (
	"net/http"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Permission model
//
//   - admin role: full access to everything.
//   - Non-admins (editor / viewer) are scoped per host by the host's security tag:
//     a user permission {tag, view|edit} grants access to hosts carrying that tag
//     ("*" matches every tag, "untagged" matches hosts without a tag).
//   - Hosts without a tag stay visible to every non-admin with no tag permissions,
//     and editable by editors with no tag permissions (backwards compatible).

func (h *Handler) session(r *http.Request) *models.Session {
	return middleware.GetUserFromContext(r)
}

func (h *Handler) canViewHost(r *http.Request, host *models.Host) bool {
	return h.auth.CanViewHost(h.session(r), host.SecurityTag)
}

func (h *Handler) canEditHost(r *http.Request, host *models.Host) bool {
	return h.auth.CanEditHost(h.session(r), host.SecurityTag)
}

// hasAnyEdit reports whether the user may change at least something (editor/admin role,
// or a viewer that was granted edit permission on a tag).
func (h *Handler) hasAnyEdit(r *http.Request) bool {
	sess := h.session(r)
	if sess == nil {
		return false
	}
	if sess.Role == "admin" || sess.Role == "editor" {
		return true
	}
	for _, p := range h.auth.GetUserPermissions(sess) {
		if p.Permission == "edit" {
			return true
		}
	}
	return false
}

// canViewAllHosts reports whether the user is unrestricted for every host (used for full exports).
// isAdminReq reports whether the request comes from an admin.
func (h *Handler) isAdminReq(r *http.Request) bool {
	s := h.session(r)
	return s != nil && s.Role == "admin"
}

func (h *Handler) canViewAllHosts(r *http.Request) bool {
	hosts, err := h.db.ListHosts()
	if err != nil {
		return false
	}
	for i := range hosts {
		if !h.canViewHost(r, &hosts[i]) {
			return false
		}
	}
	return true
}

// anyEditMw allows users with any edit capability through (finer checks happen per host).
func (h *Handler) anyEditMw(next http.HandlerFunc) http.Handler {
	return middleware.AuthRequired(h.auth)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.hasAnyEdit(r) {
			middleware.ErrorResponse(w, http.StatusForbidden, "edit permission required")
			return
		}
		h.featureGuard("edit", next).ServeHTTP(w, r)
	}))
}

// loadHostForEdit fetches a host and verifies edit permission, writing the error response if not allowed.
func (h *Handler) loadHostForEdit(w http.ResponseWriter, r *http.Request, id int64) (*models.Host, bool) {
	host, err := h.db.GetHost(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "host not found")
		return nil, false
	}
	if !h.canEditHost(r, host) {
		middleware.ErrorResponse(w, http.StatusForbidden, "you do not have edit permission for this host")
		return nil, false
	}
	return host, true
}

// loadHostSection is loadHostForEdit plus a host section check ("*" = every section).
func (h *Handler) loadHostSection(w http.ResponseWriter, r *http.Request, id int64, section string) (*models.Host, bool) {
	host, ok := h.loadHostForEdit(w, r, id)
	if !ok {
		return nil, false
	}
	secs := h.auth.HostSections(h.session(r), host.SecurityTag)
	if len(secs) == 0 {
		return host, true
	}
	if section != "*" {
		for _, s := range secs {
			if s == section {
				return host, true
			}
		}
	}
	what := "the " + section + " section of this host"
	if section == "*" {
		what = "this whole host (you can only edit some sections)"
	}
	middleware.ErrorResponse(w, http.StatusForbidden, "you do not have permission to change "+what)
	return nil, false
}

// hasHostSection reports whether the request may change the given section of the host
// (true for users without section limits).
func (h *Handler) hasHostSection(r *http.Request, host *models.Host, section string) bool {
	secs := h.auth.HostSections(h.session(r), host.SecurityTag)
	if len(secs) == 0 {
		return true
	}
	for _, s := range secs {
		if s == section {
			return true
		}
	}
	return false
}

// loadCodeSection checks permission for a custom code block: the host's General section
// (or Routes for a route's code) and, because code can run before the host's or route's
// access rules, the Access Control section too.
func (h *Handler) loadCodeSection(w http.ResponseWriter, r *http.Request, hostID int64, routeID *int64) (*models.Host, bool) {
	sec := "general"
	if routeID != nil && *routeID > 0 {
		sec = "routes"
	}
	host, ok := h.loadHostSection(w, r, hostID, sec)
	if !ok {
		return nil, false
	}
	if !h.hasHostSection(r, host, "access") {
		middleware.ErrorResponse(w, http.StatusForbidden, "custom code can bypass access control, so it needs permission for the Access Control section of this host")
		return nil, false
	}
	return host, true
}

// loadHostForView fetches a host and verifies view permission.
func (h *Handler) loadHostForView(w http.ResponseWriter, r *http.Request, id int64) (*models.Host, bool) {
	host, err := h.db.GetHost(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "host not found")
		return nil, false
	}
	if !h.canViewHost(r, host) {
		// Do not reveal hosts the user cannot see.
		middleware.ErrorResponse(w, http.StatusNotFound, "host not found")
		return nil, false
	}
	return host, true
}
