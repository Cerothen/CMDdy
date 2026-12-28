// Package reqlog keeps a searchable history of the requests Caddy served, in its own
// SQLite database so it can grow (and be cleared) without touching the configuration.
package reqlog

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // SQLite driver

	"github.com/Cerothen/CMDdy/internal/models"
)

// Entry is one recorded request.
type Entry struct {
	ID         int64   `json:"id"`
	TS         int64   `json:"ts"` // unix milliseconds
	HostID     int64   `json:"host_id"`
	Host       string  `json:"host"`
	Method     string  `json:"method"`
	Path       string  `json:"path"`
	Query      string  `json:"query"`
	Proto      string  `json:"proto"`
	Status     int     `json:"status"`
	DurationMs float64 `json:"duration_ms"`
	Size       int64   `json:"size"`
	BytesIn    int64   `json:"bytes_in"`
	IP         string  `json:"ip"`
	Country    string  `json:"country"`
	Province   string  `json:"province"` // region part of ISO 3166-2, "" when unknown
	User       string  `json:"user"`
	UserAgent  string  `json:"user_agent"`
	Referer    string  `json:"referer"`
	Category   string  `json:"category"`
	Reason     string  `json:"reason"`
	Upstream   string  `json:"upstream"`
	UpstreamMs float64 `json:"upstream_ms"`
}

// Store is the request history database.
type Store struct {
	db   *sql.DB
	path string

	mu  sync.Mutex
	buf []Entry

	fillMu             sync.Mutex
	fill               BackfillStatus
	fillStop, fillDone chan struct{}

	// Settings returns the global request history settings.
	Settings func() models.RequestLogSettings
	// HostConfig returns the host's request history choice and whether CrowdSec is on for it.
	HostConfig func(id int64) (models.HostRequestLog, bool)
	// RouteConfig returns a route's own request history choice (Mode "" = follow the host).
	RouteConfig func(id int64) models.HostRequestLog
	// HostID maps a request hostname to a host id (0 = not a configured host).
	HostID func(host string) int64
	// Locate looks up an IP's ISO country code and province code ("" when unknown).
	Locate func(ip string) (country, province string)
	// UserHeaders are request headers that carry the signed-in user (forward auth).
	UserHeaders func() []string
}

// Open opens (or creates) the request history database.
func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	conn, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	s := &Store{db: conn, path: path}
	if _, err := conn.Exec(`CREATE TABLE IF NOT EXISTS requests (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts INTEGER NOT NULL, host_id INTEGER NOT NULL DEFAULT 0, host TEXT NOT NULL DEFAULT '',
		method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', query TEXT NOT NULL DEFAULT '',
		proto TEXT NOT NULL DEFAULT '', status INTEGER NOT NULL DEFAULT 0, duration_ms REAL NOT NULL DEFAULT 0,
		size INTEGER NOT NULL DEFAULT 0, bytes_in INTEGER NOT NULL DEFAULT 0, ip TEXT NOT NULL DEFAULT '',
		country TEXT NOT NULL DEFAULT '', user TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '',
		referer TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
		upstream TEXT NOT NULL DEFAULT '', upstream_ms REAL NOT NULL DEFAULT 0);
	CREATE INDEX IF NOT EXISTS idx_req_ts ON requests(ts);
	CREATE INDEX IF NOT EXISTS idx_req_host_ts ON requests(host_id, ts);
	CREATE INDEX IF NOT EXISTS idx_req_cat_ts ON requests(category, ts);
	CREATE INDEX IF NOT EXISTS idx_req_ip ON requests(ip);
	CREATE INDEX IF NOT EXISTS idx_req_status ON requests(status);`); err != nil {
		conn.Close()
		return nil, fmt.Errorf("create request history tables: %w", err)
	}
	if err := s.migrate(); err != nil {
		conn.Close()
		return nil, err
	}
	return s, nil
}

// Path is the database file.
func (s *Store) Path() string { return s.path }

// Close writes buffered rows and closes the database.
func (s *Store) Close() error {
	s.CancelBackfill()
	_ = s.Flush()
	return s.db.Close()
}

type logLine struct {
	Logger    string  `json:"logger"`
	TS        float64 `json:"ts"`
	Duration  float64 `json:"duration"`
	Size      int64   `json:"size"`
	BytesRead int64   `json:"bytes_read"`
	Status    int     `json:"status"`
	UserID    string  `json:"user_id"`
	Request   struct {
		RemoteIP string              `json:"remote_ip"`
		ClientIP string              `json:"client_ip"`
		Host     string              `json:"host"`
		Method   string              `json:"method"`
		URI      string              `json:"uri"`
		Proto    string              `json:"proto"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
	RespHeaders map[string][]string `json:"resp_headers"`
	// Fields added with log_append. Caddy writes numbers for numeric values, so they are
	// read loosely and turned into text.
	RawBlock    any `json:"cmddy_block"`
	RawRule     any `json:"cmddy_rule"`
	RawEvent    any `json:"cmddy_event"`
	RawAuth     any `json:"cmddy_auth"`
	RawCrowdSec any `json:"cmddy_crowdsec"`
	RawAppSec   any `json:"cmddy_appsec"` // "appsec" when AppSec blocked the request
	RawUp       any `json:"cmddy_up"`
	LogUpMs     any `json:"cmddy_upms"`
	RawUser     any `json:"cmddy_user"`
	RawRoute    any `json:"cmddy_route"`

	LogBlock, LogRule, LogEvent, LogAuth, LogCrowdSec, LogAppSec, LogUp, LogUser, LogRoute string `json:"-"`
}

func loose(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

func normHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	return strings.TrimSuffix(h, ".")
}

var blockCats = map[string]string{"fail2ban": "blocked_fail2ban", "crowdsec": "blocked_crowdsec", "lan": "blocked_lan",
	"ip": "blocked_ip", "acl": "blocked_acl", "geoip": "blocked_geoip", "ratelimit": "blocked_ratelimit"}

// classify decides the category and a short reason for a request.
func classify(l *logLine, crowdsec bool) (string, string) {
	if l.LogAppSec == "appsec" {
		return "blocked_crowdsec", "crowdsec appsec rule"
	}
	if l.LogBlock != "" {
		cat, ok := blockCats[l.LogBlock]
		if !ok {
			cat = "blocked_other"
		}
		reason := l.LogBlock
		if l.LogBlock == "acl" {
			reason = "access list default"
			if l.LogRule != "" && !strings.Contains(l.LogRule, "{") {
				reason = "access list rule " + l.LogRule
			}
		}
		return cat, reason
	}
	switch l.LogEvent {
	case "outage":
		return "outage", "down page shown"
	case "maintenance":
		return "maintenance", "maintenance page shown"
	}
	switch {
	case l.Status == 429:
		return "blocked_ratelimit", "rate limit"
	case l.Status == 403 && (l.LogCrowdSec != "" || crowdsec) && l.LogAuth == "":
		return "blocked_crowdsec", "crowdsec decision"
	case l.LogAuth != "" && (l.Status == 401 || l.Status == 403 || l.Status == 407):
		return "auth", l.LogAuth + " sign-in required"
	case l.LogAuth != "" && l.Status >= 300 && l.Status < 400 && redirectsAway(l):
		return "auth", l.LogAuth + " redirect to sign-in"
	case l.Status >= 500 || l.Status == 0:
		return "server_error", ""
	case l.Status >= 400 && models.IsFillerPath(l.Request.URI):
		return "client_error", "browser filler request (favicon, manifest...)"
	case l.Status >= 400:
		return "client_error", ""
	}
	return "permitted", ""
}

// rejection describes how a blocked request was answered: aborted connections are logged
// with status 0, which is not a server error.
func rejection(status int) string {
	switch status {
	case 0:
		return "connection closed"
	case 403:
		return "403 Forbidden"
	case 404:
		return "404 Not Found"
	case 429:
		return "429 Too Many Requests"
	}
	return strconv.Itoa(status)
}

func redirectsAway(l *logLine) bool {
	loc := ""
	if v := l.RespHeaders["Location"]; len(v) > 0 {
		loc = v[0]
	}
	if loc == "" {
		return false
	}
	u, err := url.Parse(loc)
	if err != nil || u.Host == "" {
		return false
	}
	return normHost(u.Host) != normHost(l.Request.Host)
}

func first(h map[string][]string, k string) string {
	if v := h[k]; len(v) > 0 {
		return v[0]
	}
	for kk, v := range h {
		if strings.EqualFold(kk, k) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func wants(cats []string, c string) bool {
	for _, x := range cats {
		if x == c {
			return true
		}
	}
	return false
}

// HandleLogLine records one access log line from Caddy's output.
func (s *Store) HandleLogLine(line string) {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "{") || !strings.Contains(t, `"http.log.access`) {
		return
	}
	// A Caddy still running a configuration applied before the rename to CMDdy writes
	// these fields with the old "cc_" prefix: read them the same way.
	if strings.Contains(t, `"cc_`) {
		t = strings.ReplaceAll(t, `"cc_`, `"cmddy_`)
	}
	// A Caddy without early log_append ("<key") keeps the "<" in the field name.
	if strings.Contains(t, `"<cmddy_`) {
		t = strings.ReplaceAll(t, `"<cmddy_`, `"cmddy_`)
	}
	var l logLine
	if json.Unmarshal([]byte(t), &l) != nil || !strings.HasPrefix(l.Logger, "http.log.access") {
		return
	}
	l.LogBlock, l.LogRule, l.LogEvent, l.LogAuth = loose(l.RawBlock), loose(l.RawRule), loose(l.RawEvent), loose(l.RawAuth)
	l.LogAppSec = loose(l.RawAppSec)
	l.LogCrowdSec, l.LogUp, l.LogUser, l.LogRoute = loose(l.RawCrowdSec), loose(l.RawUp), loose(l.RawUser), loose(l.RawRoute)
	set := models.DefaultRequestLogSettings()
	if s.Settings != nil {
		set = s.Settings().Normalized()
	}
	if !set.Enabled {
		return
	}
	host := normHost(l.Request.Host)
	var hostID int64
	if s.HostID != nil {
		hostID = s.HostID(host)
	}
	cats := set.Categories
	crowdsec, off := false, false
	if hostID > 0 && s.HostConfig != nil {
		hc, cs := s.HostConfig(hostID)
		crowdsec = cs
		switch hc.Mode {
		case "off":
			off = true
		case "custom":
			cats = hc.Categories
		}
	}
	// A route with its own choice (log_append cmddy_route) overrides the host's.
	if id, err := strconv.ParseInt(l.LogRoute, 10, 64); err == nil && id > 0 && s.RouteConfig != nil {
		switch rc := s.RouteConfig(id); rc.Mode {
		case "off":
			off = true
		case "custom":
			off, cats = false, rc.Categories
		}
	}
	if off {
		return
	}
	cat, reason := classify(&l, crowdsec)
	if strings.HasPrefix(cat, "blocked_") {
		// Only rejected requests record how they were rejected.
		reason += " · " + rejection(l.Status)
	}
	if !wants(cats, cat) {
		return
	}
	e := Entry{HostID: hostID, Host: host, Method: l.Request.Method, Proto: l.Request.Proto, Status: l.Status,
		DurationMs: l.Duration * 1000, Size: l.Size, BytesIn: l.BytesRead, Category: cat, Reason: reason, Upstream: l.LogUp}
	if l.TS > 0 {
		e.TS = int64(l.TS * 1000)
	} else {
		e.TS = time.Now().UnixMilli()
	}
	switch v := l.LogUpMs.(type) {
	case float64:
		e.UpstreamMs = v
	case string:
		_, _ = fmt.Sscanf(v, "%g", &e.UpstreamMs)
	}
	e.Path = l.Request.URI
	if i := strings.IndexByte(e.Path, '?'); i >= 0 {
		if set.StoreQuery {
			e.Query = e.Path[i+1:]
		}
		e.Path = e.Path[:i]
	}
	e.IP = l.Request.ClientIP
	if e.IP == "" {
		e.IP = l.Request.RemoteIP
	}
	e.User = l.UserID
	if e.User == "" && l.LogUser != "" && !strings.Contains(l.LogUser, "{") {
		e.User = l.LogUser
	}
	if e.User == "" && s.UserHeaders != nil {
		for _, hn := range s.UserHeaders() {
			if v := first(l.Request.Headers, hn); v != "" {
				e.User = v
				break
			}
		}
	}
	if set.StoreUA {
		e.UserAgent = first(l.Request.Headers, "User-Agent")
		e.Referer = first(l.Request.Headers, "Referer")
	}
	if s.Locate != nil && e.IP != "" {
		e.Country, e.Province = s.Locate(e.IP)
	}
	s.mu.Lock()
	s.buf = append(s.buf, e)
	n := len(s.buf)
	s.mu.Unlock()
	if n >= 500 {
		_ = s.Flush()
	}
}

// Flush writes buffered rows. When the write fails (for example the database is
// locked) the rows go back to the front of the buffer for the next flush, up to a cap.
func (s *Store) Flush() error {
	s.mu.Lock()
	rows := s.buf
	s.buf = nil
	s.mu.Unlock()
	if len(rows) == 0 {
		return nil
	}
	err := s.write(rows)
	if err != nil {
		s.mu.Lock()
		s.buf = append(rows, s.buf...)
		if over := len(s.buf) - maxBuffered; over > 0 {
			s.buf = s.buf[over:] // drop the oldest rather than grow without bound
		}
		s.mu.Unlock()
	}
	return err
}

// maxBuffered caps the rows kept in memory while the database refuses writes.
const maxBuffered = 20000

func (s *Store) write(rows []Entry) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO requests (ts,host_id,host,method,path,query,proto,status,duration_ms,size,bytes_in,ip,country,province,user,user_agent,referer,category,reason,upstream,upstream_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, e := range rows {
		if _, err := st.Exec(e.TS, e.HostID, e.Host, e.Method, e.Path, e.Query, e.Proto, e.Status, e.DurationMs, e.Size, e.BytesIn,
			e.IP, e.Country, e.Province, e.User, e.UserAgent, e.Referer, e.Category, e.Reason, e.Upstream, e.UpstreamMs); err != nil {
			_ = st.Close()
			_ = tx.Rollback()
			return err
		}
	}
	_ = st.Close()
	return tx.Commit()
}

// Prune removes rows past the retention time and above the row limit.
func (s *Store) Prune() (int64, error) {
	set := models.DefaultRequestLogSettings()
	if s.Settings != nil {
		set = s.Settings().Normalized()
	}
	var total int64
	cut := time.Now().Add(-time.Duration(set.RetentionSec) * time.Second).UnixMilli()
	res, err := s.db.Exec(`DELETE FROM requests WHERE ts < ?`, cut)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	total += n
	if set.MaxRows > 0 {
		var maxID, count int64
		_ = s.db.QueryRow(`SELECT COALESCE(MAX(id),0), COUNT(*) FROM requests`).Scan(&maxID, &count)
		if count > int64(set.MaxRows) {
			var edge int64
			if err := s.db.QueryRow(`SELECT id FROM requests ORDER BY id DESC LIMIT 1 OFFSET ?`, set.MaxRows).Scan(&edge); err == nil {
				res, err := s.db.Exec(`DELETE FROM requests WHERE id <= ?`, edge)
				if err == nil {
					n, _ := res.RowsAffected()
					total += n
				}
			}
		}
	}
	return total, nil
}

// Run flushes every two seconds and prunes every hour until stop closes.
func (s *Store) Run(stop <-chan struct{}) {
	flush := time.NewTicker(2 * time.Second)
	prune := time.NewTicker(time.Hour)
	defer flush.Stop()
	defer prune.Stop()
	_, _ = s.Prune()
	for {
		select {
		case <-stop:
			_ = s.Flush()
			return
		case <-flush.C:
			_ = s.Flush()
		case <-prune.C:
			if n, _ := s.Prune(); n > 10000 {
				_, _ = s.db.Exec(`PRAGMA incremental_vacuum`)
			}
		}
	}
}

// Filter narrows a search.
type Filter struct {
	From, To   int64 // unix ms
	HostIDs    []int64
	Categories []string
	// Status, IP, Country, Path, User and Hostname take a comma-separated list: a row
	// matches when any entry matches.
	Status   string // "404", "4xx", "500-599"
	Method   string
	IP       string // exact IP or CIDR
	Country  string // "CA", or one province: "CA-ON" ("CA-UNK" = province unknown)
	Path     string // substring, or prefix with trailing *
	User     string
	Hostname string // exact requested hostname
	Text     string // anywhere: path, query, user agent, referer, reason, upstream
	MinMs    float64
	Blocked  bool   // only blocked categories
	Net      string // "" = every address, NetPublic or NetLAN
	Limit    int
	Offset   int
	Sort     string // ts, -ts, duration, -duration, status
}

func (f Filter) where() (string, []interface{}) {
	var w []string
	var a []interface{}
	if f.From > 0 {
		w, a = append(w, "ts >= ?"), append(a, f.From)
	}
	if f.To > 0 {
		w, a = append(w, "ts <= ?"), append(a, f.To)
	}
	if len(f.HostIDs) > 0 {
		q := make([]string, len(f.HostIDs))
		for i, id := range f.HostIDs {
			q[i] = "?"
			a = append(a, id)
		}
		w = append(w, "host_id IN ("+strings.Join(q, ",")+")")
	}
	if len(f.Categories) > 0 {
		q := make([]string, len(f.Categories))
		for i, c := range f.Categories {
			q[i] = "?"
			a = append(a, c)
		}
		w = append(w, "category IN ("+strings.Join(q, ",")+")")
	}
	if f.Blocked {
		w = append(w, "category LIKE 'blocked_%'")
	}
	w, a = anyOf(w, a, f.Status, func(st string) (string, []interface{}) {
		var lo, hi int
		switch {
		case len(st) == 3 && strings.HasSuffix(strings.ToLower(st), "xx"):
			lo = int(st[0]-'0') * 100
			hi = lo + 99
		case strings.Contains(st, "-"):
			_, _ = fmt.Sscanf(st, "%d-%d", &lo, &hi)
		default:
			_, _ = fmt.Sscanf(st, "%d", &lo)
			hi = lo
		}
		return "status BETWEEN ? AND ?", []interface{}{lo, hi}
	})
	if f.Method != "" {
		w, a = append(w, "method = ?"), append(a, strings.ToUpper(f.Method))
	}
	w, a = anyOf(w, a, f.IP, func(ip string) (string, []interface{}) {
		if strings.Contains(ip, "/") || strings.HasSuffix(ip, "*") {
			// CIDR / prefix: match in Go after a cheap prefix filter.
			p := strings.TrimSuffix(ip, "*")
			if _, n, err := net.ParseCIDR(ip); err == nil {
				p = commonPrefix(n)
			}
			return "ip LIKE ?", []interface{}{p + "%"}
		}
		return "ip = ?", []interface{}{ip}
	})
	switch f.Net {
	case NetLAN:
		w = append(w, lanCond)
	case NetPublic:
		w = append(w, "NOT "+lanCond)
	}
	w, a = anyOf(w, a, f.Country, func(c string) (string, []interface{}) {
		cc, prov, one := strings.Cut(strings.ToUpper(c), "-")
		if !one {
			return "country = ?", []interface{}{cc}
		}
		if prov == UnknownProvince {
			prov = ""
		}
		return "(country = ? AND province = ?)", []interface{}{cc, prov}
	})
	w, a = anyOf(w, a, f.Path, func(p string) (string, []interface{}) {
		if strings.HasSuffix(p, "*") {
			return "path LIKE ? ESCAPE '\\'", []interface{}{likeEscape(strings.TrimSuffix(p, "*")) + "%"}
		}
		return "path LIKE ? ESCAPE '\\'", []interface{}{"%" + likeEscape(p) + "%"}
	})
	w, a = anyOf(w, a, f.User, func(u string) (string, []interface{}) {
		return "user LIKE ? ESCAPE '\\'", []interface{}{"%" + likeEscape(u) + "%"}
	})
	w, a = anyOf(w, a, f.Hostname, func(h string) (string, []interface{}) { return "host = ?", []interface{}{strings.ToLower(h)} })
	if t := strings.TrimSpace(f.Text); t != "" {
		x := "%" + likeEscape(t) + "%"
		w = append(w, "(path LIKE ? ESCAPE '\\' OR query LIKE ? ESCAPE '\\' OR user_agent LIKE ? ESCAPE '\\' OR referer LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' OR upstream LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\')")
		for i := 0; i < 9; i++ {
			a = append(a, x)
		}
	}
	if f.MinMs > 0 {
		w, a = append(w, "duration_ms >= ?"), append(a, f.MinMs)
	}
	if len(w) == 0 {
		return "", a
	}
	return " WHERE " + strings.Join(w, " AND "), a
}

// anyOf adds one condition for a comma-separated list: the entries' conditions joined by OR.
func anyOf(w []string, a []interface{}, list string, cond func(string) (string, []interface{})) ([]string, []interface{}) {
	var parts []string
	for _, v := range strings.Split(list, ",") {
		if v = strings.TrimSpace(v); v != "" {
			c, args := cond(v)
			parts, a = append(parts, c), append(a, args...)
		}
	}
	switch len(parts) {
	case 0:
		return w, a
	case 1:
		return append(w, parts[0]), a
	}
	return append(w, "("+strings.Join(parts, " OR ")+")"), a
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// commonPrefix is the literal text every address in a network starts with (for LIKE).
func commonPrefix(n *net.IPNet) string {
	ones, _ := n.Mask.Size()
	if v4 := n.IP.To4(); v4 != nil {
		parts := strings.Split(v4.String(), ".")
		k := ones / 8
		if k == 0 {
			return ""
		}
		return strings.Join(parts[:k], ".") + "."
	}
	return ""
}

const cols = `id,ts,host_id,host,method,path,query,proto,status,duration_ms,size,bytes_in,ip,country,province,user,user_agent,referer,category,reason,upstream,upstream_ms`

func scan(rows *sql.Rows) (Entry, error) {
	var e Entry
	err := rows.Scan(&e.ID, &e.TS, &e.HostID, &e.Host, &e.Method, &e.Path, &e.Query, &e.Proto, &e.Status, &e.DurationMs, &e.Size,
		&e.BytesIn, &e.IP, &e.Country, &e.Province, &e.User, &e.UserAgent, &e.Referer, &e.Category, &e.Reason, &e.Upstream, &e.UpstreamMs)
	return e, err
}

// ipFilter is the exact check for CIDR entries of the IP filter (SQL only narrows them by
// prefix). nil when no entry is a CIDR range.
func ipFilter(f Filter) func(string) bool {
	var nets []*net.IPNet
	var others []string
	for _, ip := range strings.Split(f.IP, ",") {
		if ip = strings.TrimSpace(ip); ip == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(ip); err == nil {
			nets = append(nets, n)
		} else {
			others = append(others, ip)
		}
	}
	if len(nets) == 0 {
		return nil
	}
	return func(s string) bool {
		for _, o := range others {
			if s == o || (strings.HasSuffix(o, "*") && strings.HasPrefix(s, strings.TrimSuffix(o, "*"))) {
				return true
			}
		}
		p := net.ParseIP(s)
		for _, n := range nets {
			if p != nil && n.Contains(p) {
				return true
			}
		}
		return false
	}
}

// Search returns matching rows (newest first by default) and the total match count.
func (s *Store) Search(f Filter) ([]Entry, int64, error) {
	_ = s.Flush()
	where, args := f.where()
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	order := "ts DESC, id DESC"
	switch f.Sort {
	case "ts":
		order = "ts ASC, id ASC"
	case "-duration":
		order = "duration_ms DESC"
	case "duration":
		order = "duration_ms ASC"
	case "status":
		order = "status DESC, ts DESC"
	}
	match := ipFilter(f)
	var total int64
	if match == nil {
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM requests`+where, args...).Scan(&total); err != nil {
			return nil, 0, err
		}
		args = append(args, f.Limit, f.Offset)
		rows, err := s.db.Query(`SELECT `+cols+` FROM requests`+where+` ORDER BY `+order+` LIMIT ? OFFSET ?`, args...)
		if err != nil {
			return nil, 0, err
		}
		defer rows.Close()
		out := []Entry{}
		for rows.Next() {
			e, err := scan(rows)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, e)
		}
		return out, total, rows.Err()
	}
	rows, err := s.db.Query(`SELECT `+cols+` FROM requests`+where+` ORDER BY `+order, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, 0, err
		}
		if !match(e.IP) {
			continue
		}
		if total >= int64(f.Offset) && len(out) < f.Limit {
			out = append(out, e)
		}
		total++
	}
	return out, total, rows.Err()
}

// Get returns one row.
func (s *Store) Get(id int64) (*Entry, error) {
	_ = s.Flush()
	rows, err := s.db.Query(`SELECT `+cols+` FROM requests WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, sql.ErrNoRows
	}
	e, err := scan(rows)
	return &e, err
}

// Each calls fn for every matching row, oldest first (for exports).
func (s *Store) Each(f Filter, fn func(Entry) error) error {
	_ = s.Flush()
	where, args := f.where()
	rows, err := s.db.Query(`SELECT `+cols+` FROM requests`+where+` ORDER BY ts ASC, id ASC`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	match := ipFilter(f)
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return err
		}
		if match != nil && !match(e.IP) {
			continue
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Count is a value with its number of requests.
type Count struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// CountryCount is one country's requests, and how many of them were blocked.
type CountryCount struct {
	Key     string `json:"key"`
	Count   int64  `json:"count"`
	Blocked int64  `json:"blocked"`
	// Provinces are the known ones; the rest of Count has no province.
	Provinces []ProvinceCount `json:"provinces,omitempty"`
}

// Bucket is one time slice of the summary chart.
type Bucket struct {
	TS      int64            `json:"ts"`
	Total   int64            `json:"total"`
	ByGroup map[string]int64 `json:"by_group"`
	AvgMs   float64          `json:"avg_ms"`
}

// Summary describes the rows a filter matches.
type Summary struct {
	Total      int64    `json:"total"`
	AvgMs      float64  `json:"avg_ms"`
	P95Ms      float64  `json:"p95_ms"`
	Categories []Count  `json:"categories"`
	Hosts      []Count  `json:"hosts"`
	IPs        []Count  `json:"ips"`
	Paths      []Count  `json:"paths"`
	Countries  []Count  `json:"countries"`
	Statuses   []Count  `json:"statuses"`
	Users      []Count  `json:"users"`
	Buckets    []Bucket `json:"buckets"`
	BucketSec  int64    `json:"bucket_sec"`
	Oldest     int64    `json:"oldest"`
	// CountryMap counts every country (not only the top ones) for the world map.
	CountryMap []CountryCount `json:"country_map"`
}

// Group maps a category to the chart group it is drawn in.
func Group(cat string) string {
	switch {
	case strings.HasPrefix(cat, "blocked_"):
		return "blocked"
	case cat == "client_error" || cat == "server_error" || cat == "outage":
		return "error"
	case cat == "auth":
		return "auth"
	case cat == "maintenance":
		return "maintenance"
	}
	return "permitted"
}

func (s *Store) top(where string, args []interface{}, col string, n int) []Count {
	out := []Count{}
	q := `SELECT ` + col + `, COUNT(*) c FROM requests` + where + ` GROUP BY 1 ORDER BY c DESC LIMIT ?`
	rows, err := s.db.Query(q, append(append([]interface{}{}, args...), n)...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var c Count
		var k interface{}
		if rows.Scan(&k, &c.Count) == nil {
			c.Key = fmt.Sprint(k)
			if c.Key == "" {
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

// countryMap counts the matching rows of every known country and its provinces, with the blocked ones.
func (s *Store) countryMap(where string, args []interface{}) []CountryCount {
	out := []CountryCount{}
	cond := " WHERE country <> ''"
	if where != "" {
		cond = where + " AND country <> ''"
	}
	rows, err := s.db.Query(`SELECT country, province, COUNT(*), COALESCE(SUM(category LIKE 'blocked_%'),0) FROM requests`+cond+` GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	at := map[string]int{}
	for rows.Next() {
		var cc string
		var p ProvinceCount
		if rows.Scan(&cc, &p.Key, &p.Count, &p.Blocked) != nil {
			continue
		}
		i, ok := at[cc]
		if !ok {
			i = len(out)
			at[cc] = i
			out = append(out, CountryCount{Key: cc})
		}
		out[i].Count += p.Count
		out[i].Blocked += p.Blocked
		if p.Key != "" {
			out[i].Provinces = append(out[i].Provinces, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// CountryCounts is the country map alone (the dashboard widget), without the rest of a summary.
func (s *Store) CountryCounts(f Filter) []CountryCount {
	_ = s.Flush()
	where, args := f.where()
	return s.countryMap(where, args)
}

// Totals are the headline numbers of the rows a filter matches.
type Totals struct {
	Total      int64
	AvgMs      float64
	P95Ms      float64
	Categories map[string]int64
	Statuses   map[int]int64
}

// Totals counts the matching rows in one pass, without the top lists and time buckets of
// Summarize (the dashboard and the statistics API ask for these often).
func (s *Store) Totals(f Filter) (*Totals, error) {
	_ = s.Flush()
	where, args := f.where()
	t := &Totals{Categories: map[string]int64{}, Statuses: map[int]int64{}}
	rows, err := s.db.Query(`SELECT category, status, COUNT(*), COALESCE(SUM(duration_ms),0) FROM requests`+where+` GROUP BY 1, 2`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ms float64
	for rows.Next() {
		var cat string
		var status int
		var n int64
		var d float64
		if err := rows.Scan(&cat, &status, &n, &d); err != nil {
			return nil, err
		}
		t.Total += n
		t.Categories[cat] += n
		t.Statuses[status] += n
		ms += d
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close() // the store has one connection: free it for the next query
	if t.Total > 0 {
		t.AvgMs = ms / float64(t.Total)
	}
	t.P95Ms = s.p95(where, args, t.Total)
	return t, nil
}

// p95 is the 95th percentile duration of the total rows that where matches.
func (s *Store) p95(where string, args []interface{}, total int64) (ms float64) {
	if total <= 0 {
		return 0
	}
	off := min(int64(float64(total)*0.95), total-1)
	_ = s.db.QueryRow(`SELECT duration_ms FROM requests`+where+` ORDER BY duration_ms LIMIT 1 OFFSET ?`, append(append([]interface{}{}, args...), off)...).Scan(&ms)
	return ms
}

// SummaryTop is how many entries each top list of a summary holds.
const SummaryTop = 100

// Summarize counts the rows a filter matches (the IP filter is applied as a prefix here).
func (s *Store) Summarize(f Filter) (*Summary, error) {
	_ = s.Flush()
	where, args := f.where()
	sum := &Summary{}
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(AVG(duration_ms),0) FROM requests`+where, args...).Scan(&sum.Total, &sum.AvgMs); err != nil {
		return nil, err
	}
	_ = s.db.QueryRow(`SELECT COALESCE(MIN(ts),0) FROM requests`).Scan(&sum.Oldest)
	sum.P95Ms = s.p95(where, args, sum.Total)
	// The page shows the first few of each list and lets you pick from all of them.
	sum.Categories = s.top(where, args, "category", SummaryTop)
	sum.Hosts = s.top(where, args, "host", SummaryTop)
	sum.IPs = s.top(where, args, "ip", SummaryTop)
	sum.Paths = s.top(where, args, "path", SummaryTop)
	sum.Countries = s.top(where, args, "country", SummaryTop)
	sum.CountryMap = s.countryMap(where, args)
	sum.Statuses = s.top(where, args, "status", SummaryTop)
	sum.Users = s.top(where, args, "user", SummaryTop)

	from, to := f.From, f.To
	if to <= 0 {
		to = time.Now().UnixMilli()
	}
	if from <= 0 {
		from = sum.Oldest
		if from <= 0 || from > to {
			from = to - 3600_000
		}
	}
	span := (to - from) / 1000
	steps := []int64{60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 7 * 86400}
	bsec := steps[len(steps)-1]
	for _, st := range steps {
		if span/st <= 96 {
			bsec = st
			break
		}
	}
	sum.BucketSec = bsec
	bms := bsec * 1000
	start := from / bms * bms
	for t := start; t <= to; t += bms {
		sum.Buckets = append(sum.Buckets, Bucket{TS: t, ByGroup: map[string]int64{"permitted": 0, "auth": 0, "maintenance": 0, "error": 0, "blocked": 0}})
	}
	idx := map[int64]*Bucket{}
	for i := range sum.Buckets {
		idx[sum.Buckets[i].TS] = &sum.Buckets[i]
	}
	q := `SELECT (ts / ?) * ?, category, COUNT(*), COALESCE(SUM(duration_ms),0) FROM requests` + where + ` GROUP BY 1, 2`
	rows, err := s.db.Query(q, append([]interface{}{bms, bms}, args...)...)
	if err == nil {
		defer rows.Close()
		ms := map[int64]float64{}
		for rows.Next() {
			var t, n int64
			var cat string
			var d float64
			if rows.Scan(&t, &cat, &n, &d) != nil {
				continue
			}
			b := idx[t]
			if b == nil {
				continue
			}
			b.Total += n
			b.ByGroup[Group(cat)] += n
			ms[t] += d
		}
		for t, b := range idx {
			if b.Total > 0 {
				b.AvgMs = ms[t] / float64(b.Total)
			}
		}
	}
	sort.Slice(sum.Buckets, func(i, j int) bool { return sum.Buckets[i].TS < sum.Buckets[j].TS })
	return sum, nil
}

// Clear deletes rows (every row when hostID is 0) and returns how many were removed.
func (s *Store) Clear(hostID int64) (int64, error) {
	_ = s.Flush()
	var res sql.Result
	var err error
	if hostID > 0 {
		res, err = s.db.Exec(`DELETE FROM requests WHERE host_id = ?`, hostID)
	} else {
		res, err = s.db.Exec(`DELETE FROM requests`)
	}
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if hostID == 0 {
		_, _ = s.db.Exec(`VACUUM`)
	}
	return n, nil
}

// Stats returns the row count and the database size on disk.
func (s *Store) Stats() (rows int64, bytes int64, oldest int64) {
	_ = s.db.QueryRow(`SELECT COUNT(*), COALESCE(MIN(ts),0) FROM requests`).Scan(&rows, &oldest)
	for _, suf := range []string{"", "-wal"} {
		if st, err := os.Stat(s.path + suf); err == nil {
			bytes += st.Size()
		}
	}
	return
}
