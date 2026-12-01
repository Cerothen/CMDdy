package handlers

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/waflog"
)

// Global web application firewall defaults (Threat Blocking page).

func (h *Handler) handleGetWAF(w http.ResponseWriter, r *http.Request) {
	caps, _ := h.plugins.DetectCapabilities()
	hosts, _ := h.db.ListHosts()
	global := h.db.GetWAFSettings()
	type row struct {
		ID       int64  `json:"id"`
		Name     string `json:"name"`
		Mode     string `json:"mode"`
		Inherits bool   `json:"inherits"`
		Routes   int    `json:"routes_own"`
	}
	list := []row{}
	for i := range hosts {
		ho := &hosts[i]
		if ho.Type == "l4" || !h.canViewHost(r, ho) {
			continue
		}
		eff := ho.WAF.Over(global)
		n := 0
		if routes, err := h.db.ListEnabledRoutesByHost(ho.ID); err == nil {
			for j := range routes {
				if routes[j].OwnWAF() {
					n++
				}
			}
		}
		list = append(list, row{ID: ho.ID, Name: ho.Name, Mode: eff.Mode, Inherits: ho.WAF.Inherits(), Routes: n})
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"settings": global, "available": caps.WAF, "module": "github.com/corazawaf/coraza-caddy/v2", "hosts": list,
	})
}

func (h *Handler) handleSaveWAF(w http.ResponseWriter, r *http.Request) {
	var s models.WAFSettings
	if err := decodeJSON(r, &s); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.Validate(true); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.db.SaveWAFSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "waf_settings", fmt.Sprintf("Firewall defaults: %s, paranoia %d, threshold %d", s.Mode, s.Paranoia, s.AnomalyThreshold))
	h.handleGetWAF(w, r)
}

// ========== Firewall events and rule exclusions (false-positive tuning) ==========

// wafHostAccess returns a check for host ids the user may see (0, an unknown host, is
// only shown to users who may edit the global settings) and the hosts by id.
func (h *Handler) wafHostAccess(r *http.Request) (func(int64) bool, map[int64]*models.Host) {
	hosts, _ := h.db.ListHosts()
	byID := map[int64]*models.Host{}
	for i := range hosts {
		byID[hosts[i].ID] = &hosts[i]
	}
	global := canEditGlobalReq(r)
	return func(id int64) bool {
		if ho := byID[id]; ho != nil {
			return h.canViewHost(r, ho)
		}
		return global
	}, byID
}

// handleWAFEvents lists the requests the firewall scored, with the rules that matched,
// the most frequent rules and the rule exclusions.
func (h *Handler) handleWAFEvents(w http.ResponseWriter, r *http.Request) {
	allow, byID := h.wafHostAccess(r)
	f := waflog.Filter{Blocked: r.URL.Query().Get("blocked") == "1", Limit: 300}
	f.HostID, _ = strconv.ParseInt(r.URL.Query().Get("host"), 10, 64)
	events := h.waf.List(f, allow)
	type eventView struct {
		waflog.Event
		HostName      string `json:"host_name,omitempty"`
		SuggestedPath string `json:"suggested_path"`
		CanExclude    bool   `json:"can_exclude"`
	}
	views := make([]eventView, 0, len(events))
	for _, e := range events {
		v := eventView{Event: e, SuggestedPath: waflog.SuggestPath(e.Path())}
		if ho := byID[e.HostID]; ho != nil {
			v.HostName = ho.Name
			v.CanExclude = h.canEditHost(r, ho)
		} else {
			v.CanExclude = canEditGlobalReq(r)
		}
		views = append(views, v)
	}
	excl, _ := h.db.ListWAFExclusions()
	type exclView struct {
		models.WAFExclusion
		HostName string `json:"host_name,omitempty"`
		CanEdit  bool   `json:"can_edit"`
	}
	ex := []exclView{}
	for _, e := range excl {
		if !allow(e.HostID) && e.HostID != 0 {
			continue
		}
		v := exclView{WAFExclusion: e, CanEdit: canEditGlobalReq(r)}
		if ho := byID[e.HostID]; ho != nil {
			v.HostName = ho.Name
			v.CanEdit = h.canEditHost(r, ho)
		}
		ex = append(ex, v)
	}
	caps, _ := h.plugins.DetectCapabilities()
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"events": views, "top_rules": waflog.TopRules(events, 10), "exclusions": ex, "available": caps.WAF,
	})
}

// handleCreateWAFExclusion adds a rule exclusion (pending until Apply). One for every host
// needs global edit rights; one for a host needs edit rights on that host.
func (h *Handler) handleCreateWAFExclusion(w http.ResponseWriter, r *http.Request) {
	var e models.WAFExclusion
	if err := decodeJSON(r, &e); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := e.Validate(); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	where := "every host"
	if e.HostID == 0 {
		if !canEditGlobalReq(r) {
			middleware.ErrorResponse(w, http.StatusForbidden, "only editors and admins can add an exclusion for every host")
			return
		}
	} else {
		ho, ok := h.loadHostForEdit(w, r, e.HostID)
		if !ok {
			return
		}
		where = ho.Name
	}
	if s := middleware.GetUserFromContext(r); s != nil {
		e.CreatedBy = s.Username
	}
	if err := h.db.CreateWAFExclusion(&e); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "waf_exclusion_add", fmt.Sprintf("Firewall exclusion: rule %d on %s%s%s", e.RuleID, where,
		map[bool]string{true: ", path " + e.Path}[e.Path != ""], map[bool]string{true: ", variable " + e.Variable}[e.Variable != ""]))
	middleware.JSONResponse(w, http.StatusCreated, e)
}

func (h *Handler) handleDeleteWAFExclusion(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	all, _ := h.db.ListWAFExclusions()
	var found *models.WAFExclusion
	for i := range all {
		if all[i].ID == id {
			found = &all[i]
		}
	}
	if found == nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "exclusion not found")
		return
	}
	if found.HostID == 0 {
		if !canEditGlobalReq(r) {
			middleware.ErrorResponse(w, http.StatusForbidden, "only editors and admins can remove an exclusion for every host")
			return
		}
	} else if ho, err := h.db.GetHost(found.HostID); err == nil && !h.canEditHost(r, ho) {
		middleware.ErrorResponse(w, http.StatusForbidden, "you cannot edit this host")
		return
	}
	if err := h.db.DeleteWAFExclusion(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "waf_exclusion_delete", fmt.Sprintf("Removed firewall exclusion of rule %d", found.RuleID))
	w.WriteHeader(http.StatusNoContent)
}
