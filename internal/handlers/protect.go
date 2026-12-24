package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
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
	if host.Type != "l4" {
		for _, n := range caddyfile.SiteNames(host) {
			if h.generator.OPNsenseAddress(n) {
				return fmt.Errorf("%s shows the OPNsense web GUI; that is set in OPNsense under Services > CMDdy", n)
			}
		}
	}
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

// errCodeAdminOnly: raw Caddyfile code can do anything Caddy can (serve files, proxy
// anywhere, bypass access control), so only admins may add or change it.
var errCodeAdminOnly = errors.New("only admins can add or change custom Caddyfile code")

// codeChangeErr refuses a non-admin's change to custom code; unchanged code is kept.
func (h *Handler) codeChangeErr(r *http.Request, old, new string) error {
	if strings.TrimSpace(old) == strings.TrimSpace(new) || h.isAdminReq(r) {
		return nil
	}
	// Applying a saved template: its code (filled with checked values) may be used as is.
	if ok, _ := r.Context().Value(templateCodeKey{}).(map[string]bool); ok[strings.TrimSpace(new)] {
		return nil
	}
	return errCodeAdminOnly
}

// templateCodeKey marks a request made while applying a template; the value is the set
// of custom code texts the template carries.
type templateCodeKey struct{}

// safeCodeValue limits what a non-admin may fill into a template's custom code: one
// token without quotes, braces, spaces or escapes, so it can't add directives.
var safeCodeValue = regexp.MustCompile(`^[A-Za-z0-9._:/*@+=,~%-]*$`)

// templateValuesErr checks the values a non-admin fills into a template's custom code.
func templateValuesErr(body []byte, values map[string]string) error {
	code := templateCode(body)
	for name, v := range values {
		if strings.Contains(code, "{{"+name+"}}") && !safeCodeValue.MatchString(v) {
			return fmt.Errorf("%s is used in this template's custom code, so it may only contain letters, digits and . _ : / * @ + = , ~ %% -", name)
		}
	}
	return nil
}

// importCodeErr refuses imported hosts and routes with custom code from non-admins.
func (h *Handler) importCodeErr(r *http.Request, host *models.Host, routes []models.Route) error {
	if err := h.codeChangeErr(r, "", host.CustomConfig); err != nil {
		return err
	}
	for i := range routes {
		if err := h.codeChangeErr(r, "", routes[i].CustomConfig); err != nil {
			return fmt.Errorf("route %s: %w", routes[i].PathMatcher, err)
		}
	}
	return nil
}

// templateCode collects the custom code in a template body (the host's and its routes',
// or the route's), so a change to it can be told apart from other edits.
func templateCode(body []byte) string {
	var b struct {
		CustomConfig string `json:"custom_config"`
		Routes       []struct {
			CustomConfig string `json:"custom_config"`
		} `json:"routes"`
	}
	_ = json.Unmarshal(body, &b)
	var parts []string
	for _, c := range append([]string{b.CustomConfig}, func() []string {
		out := make([]string, 0, len(b.Routes))
		for _, rt := range b.Routes {
			out = append(out, rt.CustomConfig)
		}
		return out
	}()...) {
		if c = strings.TrimSpace(c); c != "" {
			parts = append(parts, c)
		}
	}
	return strings.Join(parts, "\n\x00\n")
}
