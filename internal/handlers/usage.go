package handlers

import (
	"net/http"
	"strconv"

	"github.com/Cerothen/CMDdy/internal/middleware"
)

// usageRef is one host that uses an Access Control item.
type usageRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// handleAccessUsage lists, for every Access Control item, the hosts that use it (only the
// hosts the user may see; "hidden" counts the others).
func (h *Handler) handleAccessUsage(w http.ResponseWriter, r *http.Request) {
	all, err := h.db.ListHosts()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	visible := map[int64]bool{}
	for _, v := range h.visibleHosts(r) {
		visible[v.ID] = true
	}
	type bucket struct {
		Hosts  []usageRef `json:"hosts"`
		Hidden int        `json:"hidden"`
	}
	out := map[string]map[string]*bucket{
		"forward_auth": {}, "basic_auth": {}, "access_list": {}, "security_policy": {}, "rate_limit": {},
	}
	add := func(kind string, id int64, key string, hostID int64, name string) {
		k := key
		if k == "" {
			k = strconv.FormatInt(id, 10)
		}
		b := out[kind][k]
		if b == nil {
			b = &bucket{Hosts: []usageRef{}}
			out[kind][k] = b
		}
		if visible[hostID] {
			b.Hosts = append(b.Hosts, usageRef{ID: hostID, Name: name})
		} else {
			b.Hidden++
		}
	}
	rs := h.db.GetRateLimitSettings()
	for _, ho := range all {
		name := ho.Name
		if name == "" {
			name = ho.Hostnames
		}
		// Items linked by the host itself, then by its enabled routes (marked "(route)");
		// each host is counted once per item.
		seen := map[string]bool{}
		link := func(kind string, id *int64, label string) {
			if id == nil {
				return
			}
			k := kind + ":" + strconv.FormatInt(*id, 10)
			if seen[k] {
				return
			}
			seen[k] = true
			add(kind, *id, "", ho.ID, label)
		}
		link("forward_auth", ho.ForwardAuthID, name)
		link("basic_auth", ho.BasicAuthGroupID, name)
		link("access_list", ho.AccessListID, name)
		link("security_policy", ho.SecurityPolicyID, name)
		if routes, err := h.db.ListRoutesByHost(ho.ID); err == nil {
			for _, rt := range routes {
				if rt.Disabled {
					continue
				}
				link("forward_auth", rt.ForwardAuthID, name+" (route)")
				if rt.AccessOverride {
					link("forward_auth", rt.Access.ForwardAuthID, name+" (route)")
					link("basic_auth", rt.Access.BasicAuthGroupID, name+" (route)")
					link("access_list", rt.Access.AccessListID, name+" (route)")
					link("security_policy", rt.Access.SecurityPolicyID, name+" (route)")
				}
			}
		}
		if ho.Type == "l4" {
			continue
		}
		mode := ho.RateLimit.Mode
		if mode == "global" || mode == "both" || (mode == "" && rs.ApplyToAll) {
			for _, z := range rs.Zones {
				add("rate_limit", 0, "global:"+z.Name, ho.ID, name)
			}
		}
		if mode == "custom" || mode == "both" {
			for _, z := range ho.RateLimit.Zones {
				add("rate_limit", 0, "host:"+z.Name, ho.ID, name)
			}
		}
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}
