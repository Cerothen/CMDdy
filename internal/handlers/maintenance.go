package handlers

import (
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
)

// maintState remembers which hosts are in maintenance, to notice changes.
type maintState struct {
	mu     sync.Mutex
	active map[int64]bool
}

// inMaintenance reports whether host id is in maintenance now (used to mute health alerts).
func (h *Handler) inMaintenance(id int64) bool {
	h.maint.mu.Lock()
	defer h.maint.mu.Unlock()
	return h.maint.active[id]
}

// runMaintenance keeps the maintenance page files in step with each host's switch and
// schedule, every 15 seconds.
func (h *Handler) runMaintenance(stop <-chan struct{}) {
	h.syncMaintenance()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			h.syncMaintenance()
		}
	}
}

// syncMaintenance writes or removes data/maintenance/host-<id>.html for every host.
func (h *Handler) syncMaintenance() {
	hosts, err := h.db.ListHosts()
	if err != nil {
		return
	}
	dir := models.MaintenanceDir(h.dataDir)
	now := time.Now()
	h.maint.mu.Lock()
	if h.maint.active == nil {
		h.maint.active = map[int64]bool{}
	}
	prev := h.maint.active
	next := map[int64]bool{}
	h.maint.mu.Unlock()
	keep := map[string]bool{}
	for i := range hosts {
		hst := &hosts[i]
		on := hst.Enabled && hst.Type != "l4" && hst.Maintenance.ActiveAt(now)
		file := filepath.Join(dir, models.MaintenanceFile(hst.ID))
		if on {
			next[hst.ID] = true
			keep[models.MaintenanceFile(hst.ID)] = true
			page := renderMaintenancePage(hst)
			if old, err := os.ReadFile(file); err != nil || string(old) != page {
				_ = os.MkdirAll(dir, 0o755)
				_ = os.WriteFile(file, []byte(page), 0o644)
			}
		}
		if on != prev[hst.ID] && h.notifier != nil {
			ev := notify.Event{Kind: models.NotifyMaintenance, Key: "maint:" + strconv.FormatInt(hst.ID, 10) + ":" + strconv.FormatBool(on)}
			if on {
				ev.Title = hst.Name + " is in maintenance"
				ev.Message = "Visitors to " + hst.Name + " now see the maintenance page."
				if end, ok := hst.Maintenance.EndTime(); ok {
					ev.Message += " It ends " + end.Local().Format("2006-01-02 15:04") + "."
				}
			} else {
				ev.Title = hst.Name + " is out of maintenance"
				ev.Message = hst.Name + " is serving visitors again."
			}
			h.notifier.Forget("maint:" + strconv.FormatInt(hst.ID, 10) + ":" + strconv.FormatBool(!on))
			h.notifier.Notify(ev)
		}
	}
	// Remove pages of hosts that left maintenance (or were deleted).
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "host-") && strings.HasSuffix(e.Name(), ".html") && !keep[e.Name()] {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	h.maint.mu.Lock()
	h.maint.active = next
	h.maint.mu.Unlock()
}

// renderMaintenancePage builds the page visitors see.
func renderMaintenancePage(hst *models.Host) string {
	msg := strings.TrimSpace(hst.Maintenance.Message)
	if msg == "" {
		msg = hst.Name + " is down for scheduled maintenance. Please check back soon."
	}
	back := ""
	if end, ok := hst.Maintenance.EndTime(); ok {
		back = `<p class="since">Expected back by ` + html.EscapeString(end.Local().Format("Mon 2 Jan 2006, 15:04 MST")) + `</p>`
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="120">
<title>Down for maintenance</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#101418;color:#e6e9ee}
.box{max-width:520px;padding:40px 32px;text-align:center}.dot{width:14px;height:14px;border-radius:50%;background:#e0a526;display:inline-block;margin-bottom:18px;box-shadow:0 0 0 6px rgba(224,165,38,.2)}
h1{font-size:1.5rem;margin:0 0 12px}p{color:#a8b0bb;line-height:1.5;margin:6px 0;white-space:pre-line}.since{font-size:.85rem}</style></head>
<body><div class="box"><span class="dot"></span><h1>Down for maintenance</h1><p>` + html.EscapeString(msg) + `</p>` + back + `</div></body></html>`
}

// normalizeMaintenance cleans a host's maintenance settings from the editor.
func normalizeMaintenance(m *models.HostMaintenance) error {
	m.Message = strings.TrimSpace(m.Message)
	if len(m.Message) > 2000 {
		m.Message = m.Message[:2000]
	}
	for _, f := range []*string{&m.Start, &m.End} {
		*f = strings.TrimSpace(*f)
		if *f == "" {
			continue
		}
		t, ok := models.HostMaintenance{Start: *f}.StartTime()
		if !ok {
			return errors.New("maintenance time " + strconv.Quote(*f) + " is not a date and time")
		}
		*f = t.Format(time.RFC3339)
	}
	if s, ok := m.StartTime(); ok {
		if e, ok2 := m.EndTime(); ok2 && !e.After(s) {
			return errors.New("maintenance must end after it starts")
		}
	}
	var ips []string
	for _, v := range models.SplitList(m.Bypass) {
		if !validIPToken(v) {
			return errors.New("maintenance bypass " + strconv.Quote(v) + " is not an IP address or CIDR range")
		}
		ips = append(ips, v)
	}
	m.Bypass = models.JoinLines(ips)
	return nil
}

// handleHostMaintenance switches maintenance on or off right away
// (POST /api/hosts/{id}/maintenance {"on": true}).
func (h *Handler) handleHostMaintenance(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "bad host id")
		return
	}
	hst, err := h.db.GetHost(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "host not found")
		return
	}
	if !h.canEditHost(r, hst) {
		middleware.ErrorResponse(w, http.StatusForbidden, "you can't change this host")
		return
	}
	var body struct {
		On bool `json:"on"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "bad request")
		return
	}
	needsApply, err := h.setMaintenance(hst, body.On)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.syncMaintenance()
	state := "off"
	if body.On {
		state = "on"
	}
	h.auditLog(r, "host_maintenance", "Maintenance "+state+" for "+hst.Name)
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"on": h.inMaintenance(id), "needs_apply": needsApply})
}

// setMaintenance switches a host's maintenance on or off and stores it. needsApply is
// true when the running Caddyfile lacks the host's maintenance page (the host was never
// applied, or not since the page became part of every host). The caller runs
// syncMaintenance.
func (h *Handler) setMaintenance(hst *models.Host, on bool) (needsApply bool, err error) {
	m := hst.Maintenance
	if on {
		if applied, ok := h.appliedText(); ok {
			needsApply = !strings.Contains(applied, models.MaintenanceFile(hst.ID))
		}
		m.On = true
		// A manual switch-on ignores an end time that has already passed.
		if end, ok := m.EndTime(); ok && !end.After(time.Now()) {
			m.End = ""
		}
	} else {
		m.On = false
		// Switching off also ends a scheduled window that is running now.
		if s, ok := m.StartTime(); ok && !s.After(time.Now()) {
			m.Start, m.End = "", ""
		}
	}
	return needsApply, h.db.SetHostMaintenance(hst.ID, m)
}
