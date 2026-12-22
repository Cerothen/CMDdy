package handlers

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/reqlog"
)

// reqHostCache keeps per-host request history choices without a database read per line.
type reqHostCache struct {
	mu     sync.Mutex
	at     time.Time
	byID   map[int64]models.Host
	routes map[int64]models.HostRequestLog // routes with their own request history choice
	geo    *maxminddb.Reader
	geoMod time.Time
	geoAt  time.Time
	geoP   string
}

// SetRequestsDB opens the request history database (config.yaml requests_db_path).
func (h *Handler) SetRequestsDB(path string) error {
	st, err := reqlog.Open(path)
	if err != nil {
		return err
	}
	c := &reqHostCache{}
	st.Settings = h.db.GetRequestLogSettings
	st.HostID = h.history.HostID
	st.HostConfig = func(id int64) (models.HostRequestLog, bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.byID == nil || time.Since(c.at) > 30*time.Second {
			c.at = time.Now()
			c.byID = map[int64]models.Host{}
			c.routes = map[int64]models.HostRequestLog{}
			if hosts, err := h.db.ListHosts(); err == nil {
				for _, x := range hosts {
					c.byID[x.ID] = x
					rs, _ := h.db.ListRoutesByHost(x.ID)
					for _, r := range rs {
						if r.RequestLog.Mode != "" {
							c.routes[r.ID] = r.RequestLog
						}
					}
				}
			}
		}
		x := c.byID[id]
		return x.RequestLog, x.CrowdSecEnabled
	}
	// Routes are only asked about after their host (HostConfig fills the cache).
	st.RouteConfig = func(id int64) models.HostRequestLog {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.routes[id]
	}
	st.Country = func(ip string) string {
		p := net.ParseIP(ip)
		if p == nil || p.IsPrivate() || p.IsLoopback() {
			return ""
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if time.Since(c.geoAt) > time.Minute {
			c.geoAt = time.Now()
			path := h.generator.GeoIPDBPath()
			if fi, err := os.Stat(path); err == nil && (path != c.geoP || !fi.ModTime().Equal(c.geoMod)) {
				if r, err := maxminddb.Open(path); err == nil {
					if c.geo != nil {
						_ = c.geo.Close()
					}
					c.geo, c.geoP, c.geoMod = r, path, fi.ModTime()
				}
			}
		}
		if c.geo == nil {
			return ""
		}
		var rec struct {
			Country struct {
				ISOCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		if c.geo.Lookup(p, &rec) != nil {
			return ""
		}
		return rec.Country.ISOCode
	}
	h.reqlog = st
	h.supervisor.AddLineHook(st.HandleLogLine)
	return nil
}

func (h *Handler) requestFilter(r *http.Request) (reqlog.Filter, bool) {
	q := r.URL.Query()
	f := reqlog.Filter{Status: q.Get("status"), Method: q.Get("method"), IP: q.Get("ip"), Country: q.Get("country"),
		Path: q.Get("path"), User: q.Get("user"), Hostname: q.Get("hostname"), Text: q.Get("q"), Sort: q.Get("sort"), Blocked: q.Get("blocked") == "1"}
	f.From, _ = strconv.ParseInt(q.Get("from"), 10, 64)
	f.To, _ = strconv.ParseInt(q.Get("to"), 10, 64)
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	f.MinMs, _ = strconv.ParseFloat(q.Get("min_ms"), 64)
	for _, c := range strings.Split(q.Get("cat"), ",") {
		if c = strings.TrimSpace(c); c != "" {
			f.Categories = append(f.Categories, c)
		}
	}
	for _, s := range strings.Split(q.Get("host"), ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			f.HostIDs = append(f.HostIDs, id)
		}
	}
	// Users scoped by security tag only see requests for hosts they can view.
	if !h.canViewAllHosts(r) {
		hosts, _ := h.db.ListHosts()
		allowed := map[int64]bool{}
		for i := range hosts {
			if h.canViewHost(r, &hosts[i]) {
				allowed[hosts[i].ID] = true
			}
		}
		var ids []int64
		if len(f.HostIDs) == 0 {
			for id := range allowed {
				ids = append(ids, id)
			}
		} else {
			for _, id := range f.HostIDs {
				if allowed[id] {
					ids = append(ids, id)
				}
			}
		}
		if len(ids) == 0 {
			return f, false
		}
		f.HostIDs = ids
	}
	return f, true
}

func (h *Handler) reqlogReady(w http.ResponseWriter) bool {
	if h.reqlog == nil {
		middleware.ErrorResponse(w, http.StatusServiceUnavailable, "the request history database is not open")
		return false
	}
	return true
}

func (h *Handler) handleSearchRequests(w http.ResponseWriter, r *http.Request) {
	if !h.reqlogReady(w) {
		return
	}
	f, ok := h.requestFilter(r)
	if !ok {
		middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"rows": []reqlog.Entry{}, "total": 0})
		return
	}
	rows, total, err := h.reqlog.Search(f)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"rows": rows, "total": total})
}

func (h *Handler) handleRequestSummary(w http.ResponseWriter, r *http.Request) {
	if !h.reqlogReady(w) {
		return
	}
	f, ok := h.requestFilter(r)
	if !ok {
		middleware.JSONResponse(w, http.StatusOK, &reqlog.Summary{})
		return
	}
	s, err := h.reqlog.Summarize(f)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, s)
}

// handleRequestCountries serves requests and blocked requests per country for the same
// filters as GET /api/requests (the dashboard's country map widget).
func (h *Handler) handleRequestCountries(w http.ResponseWriter, r *http.Request) {
	if !h.reqlogReady(w) {
		return
	}
	f, ok := h.requestFilter(r)
	if !ok {
		middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"countries": []reqlog.CountryCount{}})
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"countries": h.reqlog.CountryCounts(f)})
}

func (h *Handler) handleGetRequest(w http.ResponseWriter, r *http.Request) {
	if !h.reqlogReady(w) {
		return
	}
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	e, err := h.reqlog.Get(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "request not found")
		return
	}
	if e.HostID > 0 && !h.canViewAllHosts(r) {
		if host, err := h.db.GetHost(e.HostID); err != nil || !h.canViewHost(r, host) {
			middleware.ErrorResponse(w, http.StatusNotFound, "request not found")
			return
		}
	}
	middleware.JSONResponse(w, http.StatusOK, e)
}

func (h *Handler) handleExportRequests(w http.ResponseWriter, r *http.Request) {
	if !h.reqlogReady(w) {
		return
	}
	f, ok := h.requestFilter(r)
	stamp := time.Now().Format("20060102-150405")
	if r.URL.Query().Get("format") == "json" {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"requests-%s.jsonl\"", stamp))
		if !ok {
			return
		}
		enc := json.NewEncoder(w)
		_ = h.reqlog.Each(f, func(e reqlog.Entry) error { return enc.Encode(e) })
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"requests-%s.csv\"", stamp))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"time", "host", "method", "path", "query", "status", "duration_ms", "size", "ip", "country", "user",
		"category", "reason", "upstream", "upstream_ms", "user_agent", "referer"})
	if ok {
		_ = h.reqlog.Each(f, func(e reqlog.Entry) error {
			return cw.Write([]string{time.UnixMilli(e.TS).Format(time.RFC3339), e.Host, e.Method, e.Path, e.Query, strconv.Itoa(e.Status),
				strconv.FormatFloat(e.DurationMs, 'f', 1, 64), strconv.FormatInt(e.Size, 10), e.IP, e.Country, e.User,
				e.Category, e.Reason, e.Upstream, strconv.FormatFloat(e.UpstreamMs, 'f', 1, 64), e.UserAgent, e.Referer})
		})
	}
	cw.Flush()
}

func (h *Handler) handleClearRequests(w http.ResponseWriter, r *http.Request) {
	if !h.reqlogReady(w) {
		return
	}
	hostID, _ := strconv.ParseInt(r.URL.Query().Get("host"), 10, 64)
	n, err := h.reqlog.Clear(hostID)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.reqStats.clear()
	what := "all hosts"
	if hostID > 0 {
		what = fmt.Sprintf("host %d", hostID)
	}
	h.auditLog(r, "requests_clear", fmt.Sprintf("Cleared %d requests from the history (%s)", n, what))
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"deleted": n})
}

func (h *Handler) requestLogStatus() map[string]interface{} {
	out := map[string]interface{}{"settings": h.db.GetRequestLogSettings().Normalized(), "categories": models.RequestCategories}
	if h.reqlog != nil {
		rows, size, oldest := h.reqlog.Stats()
		out["path"] = h.reqlog.Path()
		out["rows"] = rows
		out["bytes"] = size
		out["oldest"] = oldest
	} else {
		out["error"] = "the request history database is not open"
	}
	return out
}

func (h *Handler) handleGetRequestSettings(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.requestLogStatus())
}

func (h *Handler) handleSaveRequestSettings(w http.ResponseWriter, r *http.Request) {
	var s models.RequestLogSettings
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	known := map[string]bool{}
	for _, c := range models.RequestCategories {
		known[c] = true
	}
	cats := []string{}
	for _, c := range s.Categories {
		if known[c] {
			cats = append(cats, c)
		}
	}
	s.Categories = cats
	if s.RetentionSec < 3600 {
		s.RetentionSec = 3600
	}
	if err := h.db.SaveRequestLogSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.reqlog != nil {
		go func() { _, _ = h.reqlog.Prune() }()
	}
	h.auditLog(r, "requests_settings", fmt.Sprintf("Request history settings saved (enabled=%v, keep %s)", s.Enabled, (time.Duration(s.RetentionSec)*time.Second).String()))
	middleware.JSONResponse(w, http.StatusOK, h.requestLogStatus())
}
