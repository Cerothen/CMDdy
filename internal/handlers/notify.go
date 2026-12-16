package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
)

// wireNotifications connects the health monitor, ban engine and supervisor to the notifier.
func (h *Handler) wireNotifications(sup *caddy.Supervisor) {
	h.notifier = notify.New(h.db)
	h.health.OnTransition = func(t health.Transition) {
		if t.ID > 0 && h.inMaintenance(t.ID) {
			return // planned downtime: no backend alerts
		}
		kind := models.NotifyBackendDown
		what := "Backend for " + t.Name
		if t.ID < 0 {
			what = "Sign-in service " + t.Name
		} else if t.RouteID > 0 {
			what = "Route backend for " + t.Name
		}
		if t.State == "up" {
			kind = models.NotifyBackendUp
		}
		if t.ID < 0 {
			if t.State == "up" {
				kind = models.NotifyAuthUp
			} else {
				kind = models.NotifyAuthDown
			}
		}
		ev := notify.Event{Kind: kind, Key: kind + ":" + t.Key()}
		if t.State == "up" {
			ev.Title = what + " is back up"
			ev.Message = what + " is reachable again."
			if !t.Since.IsZero() {
				ev.Message += " It was down for " + roundDur(time.Since(t.Since)) + "."
			}
			// Let the next outage notify straight away.
			h.notifier.Forget(downKind(t.ID) + ":" + t.Key())
		} else {
			ev.Title = what + " is down"
			ev.Message = what + " is not responding"
			if t.Detail != "" {
				ev.Message += ": " + t.Detail
			}
			h.notifier.Forget(upKind(t.ID) + ":" + t.Key())
		}
		h.notifier.Notify(ev)
	}
	h.threat.OnBan = h.queueBanNotice
	h.threat.OnRangesChange = h.applyBanRanges
	h.threat.OnWhitelistChange = h.applyNeverBanHosts
	sup.SetEventHook(func(kind, detail string) {
		title := "Caddy stopped unexpectedly"
		if kind == "caddy_gave_up" {
			title = "Caddy keeps crashing; automatic restarts stopped"
		}
		h.notifier.Notify(notify.Event{Kind: models.NotifyCaddyCrash, Key: kind, Title: title, Message: detail})
	})
}

func downKind(id int64) string {
	if id < 0 {
		return models.NotifyAuthDown
	}
	return models.NotifyBackendDown
}

func upKind(id int64) string {
	if id < 0 {
		return models.NotifyAuthUp
	}
	return models.NotifyBackendUp
}

func roundDur(d time.Duration) string {
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	return strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
}

// queueBanNotice adds a ban to each channel's new-ban digest.
func (h *Handler) queueBanNotice(b models.Ban) {
	if len(h.notifier.Wants(models.NotifyNewBan)) == 0 {
		return
	}
	scope := "all hosts"
	if b.HostID > 0 {
		scope = fmt.Sprintf("host %d", b.HostID)
		if ho, err := h.db.GetHost(b.HostID); err == nil && ho != nil {
			scope = ho.Name
		}
	}
	until := "permanently"
	if b.ExpiresAt != nil {
		until = "for " + roundDur(b.ExpiresAt.Sub(b.CreatedAt))
	}
	h.notifier.Notify(notify.Event{Kind: models.NotifyNewBan, Title: "New ban",
		Digest: fmt.Sprintf("%s banned on %s %s (%s)", b.IP, scope, until, b.Reason)})
}

// notifyCertDays is the longest certificate warning of the channels that want one
// (14 days when none do), so the certificate list flags what any channel warns about.
func (h *Handler) notifyCertDays() int {
	days := 0
	for _, c := range h.notifier.Wants(models.NotifyCertExpiry) {
		days = max(days, c.When.CertDays)
	}
	if days == 0 {
		days = models.DefaultNotifyWhen().CertDays
	}
	return days
}

// ---------- API ----------

// maskChannel replaces secret provider fields with the mask.
func maskChannel(c models.NotifyChannel) models.NotifyChannel {
	p := notify.ProviderByKey(c.Provider)
	cfg := make(map[string]string, len(c.Config))
	for k, v := range c.Config {
		cfg[k] = v
	}
	if p != nil {
		for _, f := range p.Fields {
			if f.Secret() && cfg[f.Key] != "" {
				cfg[f.Key] = secretMask
			}
		}
	}
	c.Config = cfg
	return c
}

// unmaskChannel puts stored secrets back where the client sent the mask. A mask
// left on a channel that changed provider (or is new) is cleared.
func unmaskChannel(in, stored models.NotifyChannel) models.NotifyChannel {
	for k, v := range in.Config {
		if v != secretMask {
			continue
		}
		if stored.Provider == in.Provider {
			in.Config[k] = stored.Config[k]
		} else {
			in.Config[k] = ""
		}
	}
	return in
}

func (h *Handler) handleGetNotify(w http.ResponseWriter, r *http.Request) {
	list, err := h.db.ListNotifyChannels()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range list {
		list[i] = maskChannel(list[i])
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"channels":     list,
		"kinds":        models.NotifyEventKinds,
		"providers":    notify.Providers(),
		"colours":      models.NotifyColours,
		"defaults":     models.DefaultNotifyWhen(),
		"history_days": h.db.NotifyHistoryDays(),
	})
}

// readChannel decodes a channel, restores masked secrets and validates it.
func (h *Handler) readChannel(r *http.Request, id string) (models.NotifyChannel, error) {
	var c models.NotifyChannel
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		return c, fmt.Errorf("invalid JSON")
	}
	if id != "" {
		c.ID = id
	}
	c = c.Normalized()
	if c.ID != "" {
		if stored, err := h.db.GetNotifyChannel(c.ID); err == nil {
			c = unmaskChannel(c, stored)
		} else {
			c = unmaskChannel(c, models.NotifyChannel{})
		}
	}
	if err := notify.Validate(&c); err != nil {
		return c, err
	}
	return c, nil
}

func (h *Handler) handleCreateNotifyChannel(w http.ResponseWriter, r *http.Request) {
	c, err := h.readChannel(r, "")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	c.ID = ""
	saved, err := h.db.SaveNotifyChannel(c)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "notify_channel", "Notification channel added: "+saved.Name)
	middleware.JSONResponse(w, http.StatusOK, maskChannel(saved))
}

func (h *Handler) handleUpdateNotifyChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.db.GetNotifyChannel(id); err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "notification channel not found")
		return
	}
	c, err := h.readChannel(r, id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := h.db.SaveNotifyChannel(c)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "notify_channel", "Notification channel saved: "+saved.Name)
	middleware.JSONResponse(w, http.StatusOK, maskChannel(saved))
}

func (h *Handler) handleDeleteNotifyChannel(w http.ResponseWriter, r *http.Request) {
	c, err := h.db.GetNotifyChannel(r.PathValue("id"))
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "notification channel not found")
		return
	}
	if err := h.db.DeleteNotifyChannel(c.ID); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "notify_channel", "Notification channel deleted: "+c.Name)
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// notifyWhenPatch changes "when to notify" on several channels; nil / absent = no change.
type notifyWhenPatch struct {
	IDs              []string        `json:"ids"`
	Events           map[string]bool `json:"events"`
	CertDays         *int            `json:"cert_days"`
	RepeatSeconds    *int            `json:"repeat_seconds"`
	BanDigestSeconds *int            `json:"ban_digest_seconds"`
	SpikeErrors      *int            `json:"spike_errors"`
	SpikePercent     *int            `json:"spike_percent"`
	CPUPercent       *int            `json:"cpu_percent"`
	MemPercent       *int            `json:"mem_percent"`
	DiskPercent      *int            `json:"disk_percent"`
	SustainSeconds   *int            `json:"sustain_seconds"`
}

func (p notifyWhenPatch) apply(w models.NotifyWhen) models.NotifyWhen {
	on := map[string]bool{}
	for _, k := range w.Events {
		on[k] = true
	}
	for k, v := range p.Events {
		on[k] = v
	}
	w.Events = []string{}
	for _, k := range models.NotifyEventKinds {
		if on[k] {
			w.Events = append(w.Events, k)
		}
	}
	for _, f := range []struct {
		v   *int
		dst *int
	}{{p.CertDays, &w.CertDays}, {p.RepeatSeconds, &w.RepeatSeconds}, {p.BanDigestSeconds, &w.BanDigestSeconds},
		{p.SpikeErrors, &w.SpikeErrors}, {p.SpikePercent, &w.SpikePercent}, {p.CPUPercent, &w.CPUPercent},
		{p.MemPercent, &w.MemPercent}, {p.DiskPercent, &w.DiskPercent}, {p.SustainSeconds, &w.SustainSeconds}} {
		if f.v != nil {
			*f.dst = *f.v
		}
	}
	return w.Normalized()
}

func (h *Handler) handleBulkNotifyWhen(w http.ResponseWriter, r *http.Request) {
	var p notifyWhenPatch
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if len(p.IDs) == 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "no channels selected")
		return
	}
	n := 0
	for _, id := range p.IDs {
		c, err := h.db.GetNotifyChannel(id)
		if err != nil {
			continue
		}
		c.When = p.apply(c.When)
		if _, err := h.db.SaveNotifyChannel(c); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		n++
	}
	h.auditLog(r, "notify_channel", fmt.Sprintf("When to notify changed on %d channels", n))
	middleware.JSONResponse(w, http.StatusOK, map[string]int{"updated": n})
}

// handleTestNotify sends a test message to one channel (as sent by the form, unsaved edits included).
func (h *Handler) handleTestNotify(w http.ResponseWriter, r *http.Request) {
	c, err := h.readChannel(r, "")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	ev := notify.Event{Kind: "test", Title: "CMDdy test notification",
		Message: "If you can read this, the " + c.Name + " channel works."}
	err = h.notifier.Send(ctx, c, ev)
	rec := models.NotifyHistory{ChannelID: c.ID, Kind: ev.Kind, Title: ev.Title, Message: ev.Message}
	if err != nil {
		rec.Error = err.Error()
	}
	_ = h.db.AddNotifyHistory(rec)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (h *Handler) handleNotifyHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	const per = 25
	list, total, err := h.db.NotifyHistory(q.Get("channel"), per, (page-1)*per)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"items": list, "total": total, "page": page,
		"pages": max(1, (total+per-1)/per)})
}

func (h *Handler) handleNotifyRetention(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Days int `json:"days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := h.db.SetNotifyHistoryDays(in.Days); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	go func() { _, _ = h.db.PruneNotifyHistory(time.Now().AddDate(0, 0, -in.Days)) }()
	h.auditLog(r, "notify_settings", fmt.Sprintf("Notification history kept for %d days", in.Days))
	middleware.JSONResponse(w, http.StatusOK, map[string]int{"days": in.Days})
}
