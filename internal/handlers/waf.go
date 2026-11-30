package handlers

import (
	"fmt"
	"net/http"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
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
