package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
)

// banDigest batches new-ban notifications.
type banDigest struct {
	mu      sync.Mutex
	pending []models.Ban
	timer   *time.Timer
}

// wireNotifications connects the health monitor, ban engine and supervisor to the notifier.
func (h *Handler) wireNotifications(sup *caddy.Supervisor) {
	h.notifier = notify.New(h.db.GetNotifySettings)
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

func (h *Handler) queueBanNotice(b models.Ban) {
	s := h.db.GetNotifySettings()
	if !s.Events[models.NotifyNewBan] {
		return
	}
	h.bans.mu.Lock()
	defer h.bans.mu.Unlock()
	h.bans.pending = append(h.bans.pending, b)
	if h.bans.timer != nil {
		return
	}
	h.bans.timer = time.AfterFunc(time.Duration(s.BanDigestSeconds)*time.Second, h.flushBanNotice)
}

func (h *Handler) flushBanNotice() {
	h.bans.mu.Lock()
	list := h.bans.pending
	h.bans.pending = nil
	h.bans.timer = nil
	h.bans.mu.Unlock()
	if len(list) == 0 {
		return
	}
	names := map[int64]string{}
	if hosts, err := h.db.ListHosts(); err == nil {
		for _, ho := range hosts {
			names[ho.ID] = ho.Name
		}
	}
	var b strings.Builder
	for i, ban := range list {
		if i == 20 {
			fmt.Fprintf(&b, "...and %d more\n", len(list)-20)
			break
		}
		scope := "all hosts"
		if ban.HostID > 0 {
			scope = names[ban.HostID]
		}
		until := "permanently"
		if ban.ExpiresAt != nil {
			until = "for " + roundDur(ban.ExpiresAt.Sub(ban.CreatedAt))
		}
		fmt.Fprintf(&b, "%s banned on %s %s (%s)\n", ban.IP, scope, until, ban.Reason)
	}
	title := fmt.Sprintf("%d new ban", len(list))
	if len(list) != 1 {
		title += "s"
	}
	h.notifier.Notify(notify.Event{Kind: models.NotifyNewBan, Key: fmt.Sprintf("ban:%d", time.Now().UnixNano()),
		Title: title, Message: strings.TrimSpace(b.String())})
}

// runCertExpiryChecks warns about certificates close to expiry, twice a day.
// ---------- API ----------

func maskNotify(s models.NotifySettings) models.NotifySettings {
	out := s
	out.Channels = make([]models.NotifyChannel, len(s.Channels))
	for i, c := range s.Channels {
		if c.Password != "" {
			c.Password = secretMask
		}
		if c.Token != "" {
			c.Token = secretMask
		}
		out.Channels[i] = c
	}
	return out
}

// unmask puts stored secrets back where the client sent the mask.
func unmaskNotify(in, stored models.NotifySettings) models.NotifySettings {
	byID := map[string]models.NotifyChannel{}
	for _, c := range stored.Channels {
		byID[c.ID] = c
	}
	for i := range in.Channels {
		c := &in.Channels[i]
		old := byID[c.ID]
		if c.Password == secretMask {
			c.Password = old.Password
		}
		if c.Token == secretMask {
			c.Token = old.Token
		}
	}
	return in
}

func (h *Handler) handleGetNotify(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"settings": maskNotify(h.db.GetNotifySettings()),
		"kinds":    models.NotifyEventKinds,
		"recent":   h.notifier.Recent(),
	})
}

func validateNotify(s models.NotifySettings) error {
	seen := map[string]bool{}
	for i, c := range s.Channels {
		if c.ID == "" {
			s.Channels[i].ID = fmt.Sprintf("ch%d", time.Now().UnixNano()+int64(i))
		}
		if seen[s.Channels[i].ID] {
			return fmt.Errorf("duplicate channel id %q", c.ID)
		}
		seen[s.Channels[i].ID] = true
		if strings.TrimSpace(c.Name) == "" {
			s.Channels[i].Name = c.Type
		}
		switch c.Type {
		case "webhook", "discord", "ntfy":
			if !strings.HasPrefix(c.URL, "http://") && !strings.HasPrefix(c.URL, "https://") {
				return fmt.Errorf("%s: URL must start with http:// or https://", s.Channels[i].Name)
			}
		case "email":
			if c.SMTPHost == "" || c.From == "" || c.To == "" {
				return fmt.Errorf("%s: SMTP server, from and to are required", s.Channels[i].Name)
			}
		default:
			return fmt.Errorf("unknown channel type %q", c.Type)
		}
	}
	return nil
}

func (h *Handler) handleSaveNotify(w http.ResponseWriter, r *http.Request) {
	var in models.NotifySettings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in = in.Normalized()
	if err := validateNotify(in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	in = unmaskNotify(in, h.db.GetNotifySettings())
	if err := h.db.SaveNotifySettings(in); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "notify_settings", fmt.Sprintf("Notification settings saved (%d channels)", len(in.Channels)))
	middleware.JSONResponse(w, http.StatusOK, maskNotify(h.db.GetNotifySettings()))
}

// handleTestNotify sends a test message to one channel (as sent by the form, unsaved edits included).
func (h *Handler) handleTestNotify(w http.ResponseWriter, r *http.Request) {
	var c models.NotifyChannel
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	stored := h.db.GetNotifySettings()
	tmp := unmaskNotify(models.NotifySettings{Channels: []models.NotifyChannel{c}}, stored).Normalized()
	c = tmp.Channels[0]
	if err := validateNotify(tmp); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	ev := notify.Event{Kind: "test", Title: "CMDdy test notification",
		Message: "If you can read this, the " + c.Name + " channel works."}
	if err := h.notifier.Send(ctx, c, ev); err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "sent"})
}
