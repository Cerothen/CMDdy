package handlers

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/localdns"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// opnsenseDNSProviders are the DNS services of this firewall that the CMDdy page in
// OPNsense can add to Local DNS.
var opnsenseDNSProviders = []string{"opnsense_dnsmasq", "opnsense_unbound"}

// opnsenseDNSLink is what the page set up last: servers with this API key are its own, and
// follow a new key, web GUI address or LAN address unless an admin changed that value.
type opnsenseDNSLink struct {
	Key  string `json:"key"`
	URL  string `json:"url"`
	IPv4 string `json:"ipv4"`
}

func (h *Handler) opnsenseDNSLink() (l opnsenseDNSLink) {
	if v, _, err := h.db.GetState(database.StateOPNsenseLocalDNS); err == nil && v != "" {
		_ = json.Unmarshal([]byte(v), &l)
	}
	return l
}

// onThisMachine reports whether a server's URL leads to this machine.
func onThisMachine(ctx context.Context, rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	own, _ := net.InterfaceAddrs()
	for _, ip := range ips {
		if ip.Unmap().IsLoopback() {
			return true
		}
		for _, a := range own {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == ip.Unmap() {
				return true
			}
		}
	}
	return false
}

// handleOPNsenseLocalDNS tells the CMDdy page in OPNsense which of the firewall's DNS
// services Local DNS has.
func (h *Handler) handleOPNsenseLocalDNS(w http.ResponseWriter, r *http.Request) {
	if !h.opnsenseKeyRequest(r) {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "only for the CMDdy page in OPNsense")
		return
	}
	servers, err := h.db.ListLocalDNSServers()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	link := h.opnsenseDNSLink()
	services := map[string]map[string]any{}
	for _, p := range opnsenseDNSProviders {
		services[p] = map[string]any{"present": false}
		for _, s := range servers {
			managed := link.Key != "" && s.Config["key"] == link.Key
			if s.Provider != p || (!managed && !onThisMachine(r.Context(), s.URL)) {
				continue
			}
			if services[p]["enabled"] == true {
				break // one that is on says more than another one that is off
			}
			services[p] = map[string]any{"present": true, "managed": managed, "name": s.Name, "enabled": s.Enabled, "last_sync": s.LastSync, "last_error": s.LastErr}
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"key": link.Key, "services": services})
}

// handleOPNsenseLocalDNSSave adds a DNS service of this firewall to Local DNS, turned off,
// and updates the servers added before. Without a provider it only updates.
func (h *Handler) handleOPNsenseLocalDNSSave(w http.ResponseWriter, r *http.Request) {
	if !h.opnsenseKeyRequest(r) {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "only for the CMDdy page in OPNsense")
		return
	}
	var in struct {
		opnsenseDNSLink
		Provider string `json:"provider"`
		Secret   string `json:"secret"`
	}
	if err := decodeJSON(r, &in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request")
		return
	}
	add := in.Provider != ""
	if add && in.Provider != opnsenseDNSProviders[0] && in.Provider != opnsenseDNSProviders[1] {
		middleware.ErrorResponse(w, http.StatusBadRequest, "unknown DNS service")
		return
	}
	if u, err := url.Parse(in.URL); err != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") || (in.Key == "") != (in.Secret == "") || (add && in.Key == "") {
		middleware.ErrorResponse(w, http.StatusBadRequest, "a loopback URL, and an API key with its secret, are required")
		return
	}
	servers, err := h.db.ListLocalDNSServers()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	last := h.opnsenseDNSLink()
	if last.Key == "" && !add {
		middleware.JSONResponse(w, http.StatusOK, map[string]any{"ok": true}) // nothing was added yet
		return
	}
	next := in.opnsenseDNSLink
	if next.Key == "" {
		next.Key = last.Key
	}
	if next.IPv4 == "" {
		next.IPv4 = last.IPv4
	}
	var changed []models.LocalDNSServer
	for _, s := range servers {
		if last.Key == "" || s.Config["key"] != last.Key {
			add = add && (s.Provider != in.Provider || !onThisMachine(r.Context(), s.URL))
			continue
		}
		add = add && s.Provider != in.Provider
		if in.Key != "" {
			s.Config["key"], s.Config["secret"] = in.Key, in.Secret
		}
		if s.URL == last.URL {
			s.URL = next.URL
		}
		if s.IPv4 == last.IPv4 {
			s.IPv4 = next.IPv4
		}
		changed = append(changed, s)
	}
	if add {
		s := models.LocalDNSServer{Provider: in.Provider, URL: next.URL, IPv4: next.IPv4,
			Config:   map[string]string{"key": in.Key, "secret": in.Secret, "skip_tls_verify": "yes"},
			HostMode: models.LocalDNSExclude, IntervalSeconds: models.DefaultLocalDNSInterval, SyncOnApply: true,
			Notes: "Added from the CMDdy page in OPNsense, for this firewall."}
		for _, p := range localdns.Providers() {
			if p.Key == in.Provider {
				s.Name = p.Label + " (This Firewall)"
			}
		}
		changed = append(changed, s)
	}
	for i := range changed {
		if err := localdns.Validate(&changed[i]); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	for _, s := range changed {
		if _, err := h.db.SaveLocalDNSServer(s); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		if s.ID == "" {
			h.auditLog(r, "local_dns", "Local DNS server added from OPNsense, turned off: "+s.Name)
		}
	}
	b, _ := json.Marshal(next)
	if err := h.db.SetState(database.StateOPNsenseLocalDNS, string(b)); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"ok": true})
}
