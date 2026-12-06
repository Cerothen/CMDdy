package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// statusEntry is one service on the public status page.
type statusEntry struct {
	Name      string   `json:"name"`
	Desc      string   `json:"description,omitempty"`
	State     string   `json:"state"` // up, down, degraded, maintenance, unknown
	Label     string   `json:"label"`
	LatencyMs *float64 `json:"latency_ms,omitempty"`
	Uptime24h *float64 `json:"uptime_24h,omitempty"`
	Uptime7d  *float64 `json:"uptime_7d,omitempty"`
	Until     string   `json:"maintenance_until,omitempty"`
}

type statusDoc struct {
	Title     string        `json:"title"`
	Intro     string        `json:"intro,omitempty"`
	Overall   string        `json:"overall"`
	Updated   time.Time     `json:"updated"`
	Services  []statusEntry `json:"services"`
	ShowLat   bool          `json:"-"`
	ShowUp    bool          `json:"-"`
	Overview  string        `json:"overview"`
	Generated string        `json:"-"`
}

// buildStatus collects the public status. Only names and states go out: no hostnames,
// addresses or errors.
func (h *Handler) buildStatus(sp models.StatusPageSettings) statusDoc {
	doc := statusDoc{Title: sp.Title, Intro: sp.Intro, Updated: time.Now().UTC(), ShowLat: sp.ShowLatency, ShowUp: sp.ShowUptime, Services: []statusEntry{}}
	hosts, _ := h.db.ListHosts()
	all := h.health.All()
	now := time.Now()
	down, maint, degraded := 0, 0, 0
	for i := range hosts {
		hst := &hosts[i]
		st, hasHealth := all[hst.ID]
		checked := hasHealth && st.Overall != "off" && st.Overall != ""
		switch hst.StatusPage.Include {
		case "hide":
			continue
		case "show":
		default:
			// Following the page default: only enabled hosts that have a health check.
			if sp.DefaultInclude == "none" || !hst.Enabled || !checked {
				continue
			}
		}
		name := hst.Name
		if n := strings.TrimSpace(hst.StatusPage.Name); n != "" {
			name = n
		}
		e := statusEntry{Name: name, Desc: strings.TrimSpace(hst.StatusPage.Description), State: "unknown", Label: "No data"}
		switch {
		case hst.Maintenance.ActiveAt(now) && hst.Enabled:
			e.State, e.Label = "maintenance", "Under maintenance"
			if end, ok := hst.Maintenance.EndTime(); ok {
				e.Until = end.UTC().Format(time.RFC3339)
			}
			maint++
		case !hst.Enabled:
			e.State, e.Label = "down", "Offline"
			down++
		case checked && st.Overall == models.OverallDown:
			e.State, e.Label = "down", "Outage"
			down++
		case checked && st.Overall == models.OverallAuthDown:
			e.State, e.Label = "down", "Sign-in unavailable"
			down++
		case checked && st.Overall == models.OverallPartial:
			e.State, e.Label = "degraded", "Partial outage"
			degraded++
		case checked && st.Overall == models.OverallUp && st.Failures > 0:
			e.State, e.Label = "degraded", "Degraded"
			degraded++
		case checked && st.Overall == models.OverallUp:
			e.State, e.Label = "up", "Operational"
		case !checked:
			e.State, e.Label = "up", "Operational"
		}
		if sp.ShowLatency && checked && st.State == "up" {
			ms := st.LastMs
			if st.CheckedBy == "caddy" && h.history != nil {
				// Caddy's checks don't time themselves: use the host's response time over the last hour.
				if _, tot, err := h.history.History(hst.ID, "hour"); err == nil {
					ms = tot.AvgMs
				}
			}
			if ms > 0 {
				v := round1(ms)
				e.LatencyMs = &v
			}
		}
		if sp.ShowUptime && checked {
			for _, win := range []struct {
				d   time.Duration
				dst **float64
			}{{24 * time.Hour, &e.Uptime24h}, {7 * 24 * time.Hour, &e.Uptime7d}} {
				from := now.Add(-win.d)
				evs, _ := h.db.HealthEvents(hst.ID, from, 5000)
				_, downSec, _ := downtime(evs, from, now, st.State == "down", st.Since)
				v := float64(int64((1-float64(downSec)/win.d.Seconds())*100000)) / 1000
				if v < 0 {
					v = 0
				}
				*win.dst = &v
			}
		}
		doc.Services = append(doc.Services, e)
	}
	switch {
	case down > 0:
		doc.Overall, doc.Overview = "down", fmt.Sprintf("%d service%s with an outage", down, plural(down))
	case degraded > 0:
		doc.Overall, doc.Overview = "degraded", fmt.Sprintf("%d service%s degraded", degraded, plural(degraded))
	case maint > 0:
		doc.Overall, doc.Overview = "maintenance", fmt.Sprintf("%d service%s under maintenance", maint, plural(maint))
	default:
		doc.Overall, doc.Overview = "up", "All systems operational"
	}
	return doc
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

var statusColors = map[string]string{"up": "#22a06b", "down": "#dc3c3d", "degraded": "#e0a526", "maintenance": "#3b82f6", "unknown": "#8a94a3"}

// renderStatusHTML builds the self-contained public page (refreshes itself every minute).
func renderStatusHTML(d statusDoc) string {
	var rows strings.Builder
	for _, e := range d.Services {
		extra := []string{}
		if e.Uptime24h != nil {
			extra = append(extra, fmt.Sprintf("%.2f%% (24 h)", *e.Uptime24h))
		}
		if e.Uptime7d != nil {
			extra = append(extra, fmt.Sprintf("%.2f%% (7 days)", *e.Uptime7d))
		}
		if e.LatencyMs != nil {
			extra = append(extra, fmt.Sprintf("%.0f ms", *e.LatencyMs))
		}
		if e.Until != "" {
			if t, err := time.Parse(time.RFC3339, e.Until); err == nil {
				extra = append(extra, `until <span class="t" data-t="`+html.EscapeString(e.Until)+`">`+t.Format("2006-01-02 15:04 UTC")+`</span>`)
			}
		}
		desc := ""
		if e.Desc != "" {
			desc = `<span class="d">` + html.EscapeString(e.Desc) + `</span>`
		}
		fmt.Fprintf(&rows, `<li><span class="dot" style="background:%s"></span><span class="nm"><span class="n">%s</span>%s</span><span class="x">%s</span><span class="s" style="color:%s">%s</span></li>`,
			statusColors[e.State], html.EscapeString(e.Name), desc, strings.Join(extra, " · "), statusColors[e.State], html.EscapeString(e.Label))
	}
	if len(d.Services) == 0 {
		rows.WriteString(`<li class="empty">No services are listed yet.</li>`)
	}
	intro := ""
	if d.Intro != "" {
		intro = `<p class="intro">` + html.EscapeString(d.Intro) + `</p>`
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="60"><meta name="robots" content="noindex">
<title>` + html.EscapeString(d.Title) + `</title>
<style>body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f1318;color:#e6e9ee}
main{max-width:720px;margin:0 auto;padding:48px 20px}h1{font-size:1.6rem;margin:0 0 8px}.intro{color:#a8b0bb;margin:0 0 24px;white-space:pre-line}
.banner{border-radius:10px;padding:16px 20px;font-weight:600;margin:20px 0;color:#fff}
ul{list-style:none;padding:0;margin:0;border:1px solid #262d36;border-radius:10px;overflow:hidden}
li{display:flex;align-items:center;gap:12px;padding:14px 18px;border-top:1px solid #262d36}li:first-child{border-top:0}
.dot{width:10px;height:10px;border-radius:50%;flex:none}.nm{display:flex;flex-direction:column}.n{font-weight:600}.d{color:#8a94a3;font-size:.8rem}.x{color:#8a94a3;font-size:.85rem;flex:1}.s{font-size:.9rem;font-weight:600}
.empty{color:#8a94a3}footer{color:#6b7480;font-size:.8rem;margin-top:16px}</style></head>
<body><main><h1>` + html.EscapeString(d.Title) + `</h1>` + intro + `
<div class="banner" style="background:` + statusColors[d.Overall] + `">` + html.EscapeString(d.Overview) + `</div>
<ul>` + rows.String() + `</ul>
<footer>Updated <span class="t" data-t="` + d.Updated.Format(time.RFC3339) + `">` + d.Updated.Format("2006-01-02 15:04 UTC") + `</span> · refreshes every minute</footer></main>
<script>document.querySelectorAll('.t').forEach(function(e){var d=new Date(e.getAttribute('data-t'));if(!isNaN(d))e.textContent=d.toLocaleString();});</script>
</body></html>`
}

// writeStatusPage refreshes data/status/index.html and status.json.
func (h *Handler) writeStatusPage() {
	sp := h.db.GetStatusPageSettings()
	dir := models.StatusDir(h.dataDir)
	if !sp.Enabled {
		_ = os.Remove(filepath.Join(dir, "index.html"))
		_ = os.Remove(filepath.Join(dir, "status.json"))
		return
	}
	doc := h.buildStatus(sp)
	_ = os.MkdirAll(dir, 0o755)
	writeAtomic(filepath.Join(dir, "index.html"), []byte(renderStatusHTML(doc)))
	b, _ := json.MarshalIndent(doc, "", "  ")
	writeAtomic(filepath.Join(dir, "status.json"), b)
}

func writeAtomic(path string, data []byte) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}

// runStatusPage rewrites the status page every 30 seconds.
func (h *Handler) runStatusPage(stop <-chan struct{}) {
	h.writeStatusPage()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			h.writeStatusPage()
		}
	}
}

// ServeStatusPage answers /status (and /status.json) on CMDdy's own port for
// people who don't publish it on a hostname. No sign-in is needed: it is public data.
func (h *Handler) ServeStatusPage(w http.ResponseWriter, r *http.Request) {
	sp := h.db.GetStatusPageSettings()
	if !sp.Enabled {
		http.NotFound(w, r)
		return
	}
	doc := h.buildStatus(sp)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Robots-Tag", "noindex")
	if strings.HasSuffix(r.URL.Path, ".json") {
		middleware.JSONResponse(w, http.StatusOK, doc)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(renderStatusHTML(doc)))
}

var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func (h *Handler) handleGetStatusPage(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.db.GetStatusPageSettings())
}

func (h *Handler) handleSaveStatusPage(w http.ResponseWriter, r *http.Request) {
	var in models.StatusPageSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "bad request")
		return
	}
	in = in.Normalized()
	if len(in.Title) > 200 || len(in.Intro) > 2000 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "title or intro is too long")
		return
	}
	old := h.db.GetStatusPageSettings()
	in.HostID, in.Hostname = old.HostID, ""
	in.HostIDs, in.Names = nil, nil // per-host choices live on the hosts now
	if err := h.db.SaveStatusPageSettings(in); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.applyStatusEnabled(in.Enabled); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.writeStatusPage()
	h.auditLog(r, "status_page", "Status page settings saved")
	middleware.JSONResponse(w, http.StatusOK, h.db.GetStatusPageSettings())
}

// statusHost returns the host that publishes the status page, if it still exists.
func (h *Handler) statusHost(sp models.StatusPageSettings) *models.Host {
	if sp.HostID == 0 {
		return nil
	}
	hst, err := h.db.GetHost(sp.HostID)
	if err != nil || hst == nil || hst.Type != models.HostTypeStatus {
		return nil
	}
	return hst
}

// applyStatusEnabled makes the status host follow the page's "enabled" switch: enabling
// the page creates the host when there is none (with the old "publish on hostname" value
// as its hostname, if any) or switches it on; disabling the page switches it off.
func (h *Handler) applyStatusEnabled(on bool) error {
	sp := h.db.GetStatusPageSettings()
	hst := h.statusHost(sp)
	if hst == nil {
		if !on && sp.Hostname == "" {
			if sp.HostID != 0 {
				sp.HostID = 0
				return h.db.SaveStatusPageSettings(sp)
			}
			return nil
		}
		id, err := h.createStatusHost(sp.Hostname, on)
		if err != nil {
			return err
		}
		sp.HostID, sp.Hostname = id, ""
		return h.db.SaveStatusPageSettings(sp)
	}
	if hst.Enabled != on {
		return h.db.SetHostEnabled(hst.ID, on)
	}
	return nil
}

// createStatusHost adds the host that serves the status page files.
func (h *Handler) createStatusHost(hostname string, enabled bool) (int64, error) {
	host := models.Host{Name: "Status Page", Hostnames: hostname, Type: models.HostTypeStatus, Enabled: enabled,
		Port80: true, Port443: true, ForceHTTPS: true, DestScheme: "http", TLSMode: "global", ProxyHeaders: DefaultProxyHeaders(),
		StatusPage: models.HostStatusPage{Include: "hide"}}
	if err := h.normalizeEndpoints(&host); err != nil {
		return 0, err
	}
	if err := normalizeHost(&host); err != nil {
		return 0, err
	}
	if hosts, err := h.db.ListHosts(); err == nil {
		for _, x := range hosts {
			if x.SortOrder >= host.SortOrder {
				host.SortOrder = x.SortOrder + 1
			}
		}
	}
	return h.db.CreateHost(&host)
}

// syncStatusFromHosts makes the page's "enabled" switch follow its status host after the
// host was switched on or off or deleted on Sites & Routes.
func (h *Handler) syncStatusFromHosts() {
	sp := h.db.GetStatusPageSettings()
	if sp.HostID == 0 {
		return
	}
	hst := h.statusHost(sp)
	switch {
	case hst == nil:
		sp.HostID, sp.Enabled = 0, false
	case hst.Enabled != sp.Enabled:
		sp.Enabled = hst.Enabled
	default:
		return
	}
	_ = h.db.SaveStatusPageSettings(sp)
	h.writeStatusPage()
}

// migrateStatusHost turns the old "publish on hostname" setting into a status host, once.
func (h *Handler) migrateStatusHost() {
	sp := h.db.GetStatusPageSettings()
	if sp.Hostname == "" || h.statusHost(sp) != nil {
		return
	}
	if err := h.applyStatusEnabled(sp.Enabled); err != nil {
		log.Printf("status page: creating its host: %v", err)
	}
}

// PUT /api/hosts/{id}/status-page: a host's status page entry only (Status Page list).
func (h *Handler) handleSaveHostStatusPage(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, ok := h.loadHostForEdit(w, r, id); !ok {
		return
	}
	var in models.HostStatusPage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "bad request")
		return
	}
	in.Normalize()
	if err := h.db.SetHostStatusPage(id, in); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.writeStatusPage()
	h.auditLog(r, "status_page", fmt.Sprintf("Status page entry of host %d saved", id))
	middleware.JSONResponse(w, http.StatusOK, in)
}

// GET /api/setup/dns?host=name (admin): what a hostname resolves to, for the setup guide.
func (h *Handler) handleSetupDNS(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))
	if !hostnameRe.MatchString(name) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "enter a hostname like app.example.com")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, name)
	out := map[string]any{"host": name, "ips": ips}
	if err != nil {
		out["error"] = "no DNS record found for " + name
		out["ips"] = []string{}
	}
	private := true
	for _, ip := range ips {
		if p := net.ParseIP(ip); p != nil && !(p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast()) {
			private = false
		}
	}
	out["private_only"] = len(ips) > 0 && private
	middleware.JSONResponse(w, http.StatusOK, out)
}
