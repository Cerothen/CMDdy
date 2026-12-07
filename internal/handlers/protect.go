package handlers

import (
	"fmt"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Hosts, routes and custom code may not publish CMDdy's data folder or proxy to Caddy's
// admin API (see caddyfile/protect.go): either would hand the database, secret.key and
// certificate keys, or control of Caddy, to anyone who can reach the site.

func (h *Handler) checkUpstreams(destHost, destPort string, ups []models.Upstream) error {
	for _, v := range strings.Split(destHost, ",") {
		if err := h.generator.CheckUpstream(v, destPort); err != nil {
			return err
		}
	}
	for _, u := range ups {
		if !u.Enabled {
			continue
		}
		if err := h.generator.CheckUpstream(u.Host, u.Port); err != nil {
			return err
		}
	}
	return nil
}

func (h *Handler) checkCode(texts ...string) error {
	for _, t := range texts {
		if err := h.generator.CheckCodeRefs(t); err != nil {
			return err
		}
	}
	return nil
}

func (h *Handler) checkHostRefs(host *models.Host) error {
	if host.Type == "static" && (strings.TrimSpace(host.RootDir) != "" || host.BrowseEnabled) {
		if err := h.generator.CheckSiteFolder(host.RootDir); err != nil {
			return err
		}
	}
	if err := h.checkUpstreams(host.DestHost, host.DestPort, host.Upstreams); err != nil {
		return err
	}
	return h.checkCode(host.CustomConfig, host.ProxyHeaders.Custom, host.ProxyHeaders.CustomDown, host.ProxyHeaders.HostValue)
}

func (h *Handler) checkRouteRefs(rt *models.Route) error {
	if rt.Type == "static" {
		if err := h.generator.CheckSiteFolder(rt.RootDir); err != nil {
			return fmt.Errorf("route %s: %v", rt.PathMatcher, err)
		}
	}
	if err := h.checkUpstreams(rt.DestHost, rt.DestPort, rt.Upstreams); err != nil {
		return err
	}
	return h.checkCode(rt.CustomConfig, rt.ProxyHeaders.Custom, rt.ProxyHeaders.CustomDown, rt.ProxyHeaders.HostValue)
}
