package handlers

import (
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Sign-in portal hosts: like the status page, every caddy-security portal gets a linked
// host on Sites & Routes (type "portal"), so it can be switched off, given TLS, access or
// monitoring settings and sees its hostname conflicts like any other host. The portal's
// hostname and the host's first hostname are kept in step both ways.

var errPortalHostDelete = errors.New("this host serves a sign-in portal; remove the portal under Access Control > Sign-in portals instead")

func portalHostName(p models.SecurityPortal) string { return "Sign-in Portal: " + p.Name }

// linkPortalHosts creates, updates or removes the hosts of sc's portals (old is the saved
// configuration, whose links are kept). It sets each portal's HostID.
func (h *Handler) linkPortalHosts(sc *models.SecurityConfig, old models.SecurityConfig) {
	hosts, err := h.db.ListHosts()
	if err != nil {
		return
	}
	byID := map[int64]*models.Host{}
	taken := map[string]bool{} // hostnames of other hosts
	for i := range hosts {
		byID[hosts[i].ID] = &hosts[i]
		if hosts[i].Type != models.HostTypePortal {
			for _, n := range models.SplitList(hosts[i].Hostnames) {
				taken[strings.ToLower(n)] = true
			}
		}
	}
	kept := map[int64]bool{}
	for i := range sc.Portals {
		p := &sc.Portals[i]
		if prev := old.Portal(p.ID); prev != nil {
			p.HostID = prev.HostID
		}
		hst := byID[p.HostID]
		if hst == nil || hst.Type != models.HostTypePortal {
			p.HostID = 0
			if p.Hostname == "" || taken[p.Hostname] {
				continue // served on its own, or the other host adds `authenticate with`
			}
			nh := models.Host{Name: portalHostName(*p), Hostnames: p.Hostname, Type: models.HostTypePortal, Enabled: true,
				Port80: true, Port443: true, ForceHTTPS: true, DestScheme: "http", TLSMode: "global", ProxyHeaders: DefaultProxyHeaders(),
				StatusPage: models.HostStatusPage{Include: "hide"}}
			if err := firstErr(h.normalizeEndpoints(&nh), normalizeHost(&nh)); err != nil {
				log.Printf("sign-in portal %q: creating its host: %v", p.Name, err)
				continue
			}
			for _, x := range hosts {
				nh.SortOrder = max(nh.SortOrder, x.SortOrder+1)
			}
			id, err := h.db.CreateHost(&nh)
			if err != nil {
				log.Printf("sign-in portal %q: creating its host: %v", p.Name, err)
				continue
			}
			p.HostID = id
			kept[id] = true
			continue
		}
		kept[hst.ID] = true
		names := models.SplitList(hst.Hostnames)
		first := ""
		if len(names) > 0 {
			first = strings.ToLower(names[0])
		}
		if first != p.Hostname || hst.Name != portalHostName(*p) {
			if first != p.Hostname {
				hst.Hostnames = strings.Join(append([]string{p.Hostname}, rest(names)...), "\n")
			}
			hst.Name = portalHostName(*p)
			if err := h.db.UpdateHost(hst); err == nil {
				_ = h.db.MarkHostPending(hst.ID)
			}
		}
	}
	// Hosts of removed portals go with them.
	for _, op := range old.Portals {
		if op.HostID != 0 && !kept[op.HostID] {
			if hst := byID[op.HostID]; hst != nil && hst.Type == models.HostTypePortal {
				_ = h.db.DeleteHost(op.HostID)
			}
		}
	}
}

func rest(s []string) []string {
	if len(s) < 2 {
		return nil
	}
	return s[1:]
}

// syncPortalFromHost copies a portal host's first hostname to its portal.
func (h *Handler) syncPortalFromHost(hst *models.Host) {
	sc := h.db.GetSecurityConfig()
	p := sc.PortalOfHost(hst.ID)
	if p == nil {
		return
	}
	names := models.SplitList(hst.Hostnames)
	if len(names) == 0 || strings.EqualFold(names[0], p.Hostname) {
		return
	}
	p.Hostname = strings.ToLower(names[0])
	if err := h.db.SaveSecurityConfig(sc); err != nil {
		log.Printf("sign-in portal %q: saving its hostname: %v", p.Name, err)
		return
	}
	_ = h.db.MarkAllHostsPending() // policies redirect to the portal's hostname
}

// migratePortalHosts gives existing portals their hosts, once.
func (h *Handler) migratePortalHosts() {
	sc := h.db.GetSecurityConfig()
	need := false
	for _, p := range sc.Portals {
		if p.HostID == 0 {
			need = true
		}
	}
	if !need {
		return
	}
	before := fmt.Sprint(sc.Portals)
	h.linkPortalHosts(&sc, sc)
	if fmt.Sprint(sc.Portals) != before {
		if err := h.db.SaveSecurityConfig(sc); err != nil {
			log.Printf("sign-in portals: linking their hosts: %v", err)
		}
	}
}
