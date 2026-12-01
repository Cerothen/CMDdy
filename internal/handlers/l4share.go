package handlers

import (
	"fmt"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// l4SharedPortError refuses an L4 host (with the given routes) that would match every
// connection on a port Caddy's HTTP sites also use: on a shared port the L4 routes see
// each connection first, so a match-everything route would take all the sites' traffic.
func (h *Handler) l4SharedPortError(host *models.Host, routes []models.Route) error {
	if host == nil || host.Type != "l4" || h.generator == nil {
		return nil
	}
	ports := h.generator.L4SharedCatchAll(host, routes, nil)
	if len(ports) == 0 {
		return nil
	}
	word := "Port " + ports[0] + " is"
	if len(ports) > 1 {
		word = "Ports " + strings.Join(ports, ", ") + " are"
	}
	return fmt.Errorf("%s also used by HTTP sites, and this layer 4 host would take every connection there. "+
		"Choose a protocol matcher (SSH, RDP, TLS or HTTP with a hostname, ...) so other traffic still reaches the sites", word)
}

// routesWith returns the host's stored routes with r added or replacing the stored copy.
func (h *Handler) routesWith(hostID int64, r *models.Route) []models.Route {
	routes, _ := h.db.ListRoutesByHost(hostID)
	for i := range routes {
		if routes[i].ID == r.ID && r.ID != 0 {
			routes[i] = *r
			return routes
		}
	}
	return append(routes, *r)
}
