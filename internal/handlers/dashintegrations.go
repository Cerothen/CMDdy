package handlers

import (
	"net/http"
	"time"

	"github.com/Cerothen/CMDdy/internal/middleware"
)

// handleDashboardIntegrations serves the dashboard's Local DNS, Dynamic DNS and
// notification widgets: a small summary, no secrets.
func (h *Handler) handleDashboardIntegrations(w http.ResponseWriter, r *http.Request) {
	type ldServer struct {
		Name     string     `json:"name"`
		Enabled  bool       `json:"enabled"`
		Records  int        `json:"records"`
		LastSync *time.Time `json:"last_sync,omitempty"`
		LastErr  string     `json:"last_error"`
	}
	type ddUpdater struct {
		Name       string     `json:"name"`
		Enabled    bool       `json:"enabled"`
		Records    int        `json:"records"`
		LastIPv4   string     `json:"last_ipv4"`
		LastIPv6   string     `json:"last_ipv6"`
		LastUpdate *time.Time `json:"last_update,omitempty"`
		LastErr    string     `json:"last_error"`
	}
	type notifyRow struct {
		Channel string    `json:"channel"`
		Time    time.Time `json:"time"`
		Kind    string    `json:"kind"`
		Title   string    `json:"title"`
		Error   string    `json:"error,omitempty"`
	}

	servers := []ldServer{}
	conflicts := 0
	if list, err := h.db.ListLocalDNSServers(); err == nil {
		recs, _ := h.db.LocalDNSRecords("")
		per := map[string]int{}
		for _, rec := range recs {
			per[rec.ServerID]++
		}
		for _, s := range list {
			servers = append(servers, ldServer{s.Name, s.Enabled, per[s.ID], s.LastSync, s.LastErr})
		}
	}
	if h.localdns != nil {
		for _, res := range h.localdns.Results() {
			for _, c := range res.Conflicts {
				if !c.Same {
					conflicts++
				}
			}
		}
	}

	updaters := []ddUpdater{}
	if list, err := h.db.ListDDNSUpdaters(); err == nil {
		for _, u := range list {
			updaters = append(updaters, ddUpdater{u.Name, u.Enabled, len(u.Records), u.LastIPv4, u.LastIPv6, u.LastUpdate, u.LastErr})
		}
	}
	hist, _ := h.db.DDNSIPHistory(10)

	recent := []notifyRow{}
	if list, _, err := h.db.NotifyHistory("", 8, 0); err == nil {
		for _, n := range list {
			recent = append(recent, notifyRow{n.Channel, n.Time, n.Kind, n.Title, n.Error})
		}
	}
	sent, failed, _ := h.db.NotifyHistoryCounts(time.Now().Add(-24 * time.Hour))
	channels, enabled := 0, 0
	if list, err := h.db.ListNotifyChannels(); err == nil {
		channels = len(list)
		for _, c := range list {
			if c.Enabled {
				enabled++
			}
		}
	}

	middleware.JSONResponse(w, http.StatusOK, map[string]any{
		"localdns": map[string]any{"servers": servers, "conflicts": conflicts},
		"ddns": map[string]any{"ipv4": h.db.CurrentDDNSIP(4), "ipv6": h.db.CurrentDDNSIP(6),
			"history": hist, "updaters": updaters},
		"notify": map[string]any{"channels": channels, "enabled": enabled, "sent_24h": sent, "failed_24h": failed, "recent": recent},
	})
}
