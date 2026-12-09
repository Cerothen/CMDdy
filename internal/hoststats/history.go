// Package hoststats keeps long-term per-host traffic history from Caddy's access logs.
//
// Requests are counted per minute in memory and flushed to the database every few
// seconds as minute rows. Condense rolls old minutes into hours, old hours into days
// and old days into weeks (all aligned to local time), so the history stays small.
package hoststats

import (
	"encoding/json"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Resolutions, finest first.
const (
	ResMinute = "m"
	ResHour   = "h"
	ResDay    = "d"
	ResWeek   = "w"
)

// Align returns the start (unix seconds) of the bucket of resolution res holding t, in local time.
func Align(res string, t time.Time) time.Time {
	t = t.In(time.Local)
	switch res {
	case ResMinute:
		return t.Truncate(time.Minute)
	case ResHour:
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.Local)
	case ResDay:
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local)
	default: // week, starting Monday
		d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local)
		wd := (int(d.Weekday()) + 6) % 7
		return d.AddDate(0, 0, -wd)
	}
}

// Next returns the start of the bucket after start.
func Next(res string, start time.Time) time.Time {
	switch res {
	case ResMinute:
		return start.Add(time.Minute)
	case ResHour:
		return Align(ResHour, start.Add(90*time.Minute))
	case ResDay:
		return start.AddDate(0, 0, 1)
	default:
		return start.AddDate(0, 0, 7)
	}
}

// RecentError is an error logged by Caddy for a host (for example an upstream dial failure).
type RecentError struct {
	Time     time.Time `json:"time"`
	Status   int       `json:"status"`
	Method   string    `json:"method"`
	URI      string    `json:"uri"`
	RemoteIP string    `json:"remote_ip"`
	Message  string    `json:"message"`
	Count    int       `json:"count"` // same message seen this many times (collapsed)
}

// PathCount counts error responses per status and path since start.
type PathCount struct {
	Status int    `json:"status"`
	Path   string `json:"path"`
	Count  int    `json:"count"`
}

type hostErrors struct {
	recent []RecentError
	paths  map[string]*PathCount
}

// Recorder collects and stores per-host history.
type Recorder struct {
	db *database.DB

	flushMu  sync.Mutex // one flush at a time (timer, chart reads and shutdown)
	mu       sync.Mutex
	pending  map[[2]int64]*database.StatRow // (host, minute) -> counts not yet written
	errs     map[int64]*hostErrors
	patterns map[string]int64
	loadedAt time.Time
	down     map[int64]bool // hosts whose backend is down: their errors are not counted
	ws       map[int64][]models.WSConn
}

// New creates a Recorder.
func New(db *database.DB) *Recorder {
	return &Recorder{db: db, pending: map[[2]int64]*database.StatRow{}, errs: map[int64]*hostErrors{}, down: map[int64]bool{}, ws: map[int64][]models.WSConn{}}
}

// SetDown tells the recorder whether a host's backend is down. While it is, failed
// requests are counted as "during outage" instead of as errors.
func (r *Recorder) SetDown(hostID int64, down bool) {
	r.mu.Lock()
	if down {
		r.down[hostID] = true
	} else {
		delete(r.down, hostID)
	}
	r.mu.Unlock()
}

type logEntry struct {
	Logger    string  `json:"logger"`
	TS        float64 `json:"ts"`
	Msg       string  `json:"msg"`
	Duration  float64 `json:"duration"`
	Size      float64 `json:"size"`
	BytesRead float64 `json:"bytes_read"`
	Status    int     `json:"status"`
	Request   struct {
		RemoteIP string              `json:"remote_ip"`
		ClientIP string              `json:"client_ip"`
		Host     string              `json:"host"`
		Method   string              `json:"method"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
}

// normHost lowercases a Host header or configured hostname and drops the scheme, port,
// path, IPv6 brackets and the trailing dot of a fully qualified name.
func normHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	if i := strings.IndexByte(h, '/'); i >= 0 {
		h = h[:i]
	}
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	return strings.TrimSuffix(h, ".")
}

func (r *Recorder) refreshLocked() {
	if time.Since(r.loadedAt) < time.Minute && r.patterns != nil {
		return
	}
	hosts, err := r.db.ListHosts()
	if err != nil {
		return // keep the old list and try again on the next line (the database may be busy)
	}
	r.loadedAt = time.Now()
	p := map[string]int64{}
	for _, h := range hosts {
		if h.Type == "l4" {
			continue
		}
		for _, n := range models.SplitList(h.Hostnames) {
			n = normHost(n)
			if _, ok := p[n]; !ok && n != "" {
				p[n] = h.ID
			}
		}
	}
	r.patterns = p
}

// InvalidateHosts makes the next log line reload the host list.
func (r *Recorder) InvalidateHosts() {
	r.mu.Lock()
	r.loadedAt = time.Time{}
	r.mu.Unlock()
}

// HostID maps a request hostname to the configured host serving it (0 when none).
func (r *Recorder) HostID(host string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hostIDLocked(normHost(host))
}

func (r *Recorder) hostIDLocked(host string) int64 {
	r.refreshLocked()
	if id, ok := r.patterns[host]; ok {
		return id
	}
	if i := strings.IndexByte(host, '.'); i > 0 {
		if id, ok := r.patterns["*"+host[i:]]; ok {
			return id
		}
	}
	return 0
}

const maxRecentErrors = 60

// HandleLogLine records one line of Caddy output (access and error logs).
func (r *Recorder) HandleLogLine(line string) {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "{") || !strings.Contains(t, `"http.log.`) {
		return
	}
	var e logEntry
	if json.Unmarshal([]byte(t), &e) != nil {
		return
	}
	access := strings.HasPrefix(e.Logger, "http.log.access")
	errLog := strings.HasPrefix(e.Logger, "http.log.error")
	if !access && !errLog {
		return
	}
	host := normHost(e.Request.Host)
	if host == "" {
		return
	}
	// Count the request in the minute it happened, not the minute the line was read
	// (lines can arrive late after a restart or under load).
	now := time.Now()
	at := now
	if e.TS > 0 {
		if t := time.Unix(0, int64(e.TS*float64(time.Second))); t.Before(now.Add(time.Minute)) {
			at = t
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.hostIDLocked(host)
	if id == 0 {
		return
	}
	ip := e.Request.ClientIP
	if ip == "" {
		ip = e.Request.RemoteIP
	}
	// The maintenance page answers 503 on purpose: count it like a down page, not as an error.
	isDown := r.down[id] || strings.Contains(t, models.MaintenanceLogMark)
	// Error lists and error paths only track server errors (5xx, or no response). 3xx and 4xx,
	// including browser filler requests such as favicon.ico, are left out.
	serverErr := e.Status >= 500 || e.Status == 0
	if errLog {
		if isDown || !serverErr {
			return
		}
		he := r.errsLocked(id)
		// Collapse repeats of the same message so one failing upstream doesn't flood the list.
		if n := len(he.recent); n > 0 && he.recent[n-1].Message == e.Msg && he.recent[n-1].Status == e.Status {
			last := &he.recent[n-1]
			last.Count++
			last.Time, last.URI, last.RemoteIP, last.Method = now, e.Request.URI, ip, e.Request.Method
			return
		}
		he.recent = append(he.recent, RecentError{Time: now, Status: e.Status, Method: e.Request.Method, URI: e.Request.URI, RemoteIP: ip, Message: e.Msg, Count: 1})
		if len(he.recent) > maxRecentErrors {
			he.recent = he.recent[len(he.recent)-maxRecentErrors:]
		}
		return
	}

	key := [2]int64{id, Align(ResMinute, at).Unix()}
	row := r.pending[key]
	if row == nil {
		row = &database.StatRow{HostID: id, Res: ResMinute, TS: key[1]}
		r.pending[key] = row
	}
	reqBytes := e.BytesRead
	if v := e.Request.Headers["Content-Length"]; reqBytes == 0 && len(v) > 0 {
		reqBytes = parseNum(v[0])
	}
	ms := e.Duration * 1000
	upgrade := models.IsUpgrade(e.Status, e.Request.Headers)
	if upgrade {
		// The duration of a WebSocket is how long it stayed open: keep it out of the
		// response times and list the connection instead.
		row.WSReqs++
		r.addWSLocked(id, models.WSConn{ClientIP: ip, Path: e.Request.URI, Closed: at, Seconds: e.Duration, Status: e.Status})
		ms = 0
	}
	row.Requests++
	switch {
	case isDown && (e.Status == 0 || e.Status >= 500):
		row.DownReqs++
	case e.Status == 0:
		row.Dropped++
	case e.Status < 300:
		row.S2xx++
	case e.Status < 400:
		row.S3xx++
	case e.Status < 500:
		row.S4xx++
	default:
		row.S5xx++
	}
	row.BytesOut += int64(e.Size)
	row.BytesIn += int64(reqBytes)
	row.DurSumMs += ms
	if ms > row.DurMaxMs {
		row.DurMaxMs = ms
	}
	if e.Status >= 500 && !isDown {
		he := r.errsLocked(id)
		p := e.Request.URI
		if i := strings.IndexByte(p, '?'); i >= 0 {
			p = p[:i]
		}
		k := strings.Join([]string{itoa(e.Status), p}, " ")
		pc := he.paths[k]
		if pc == nil {
			if len(he.paths) >= 500 {
				return
			}
			pc = &PathCount{Status: e.Status, Path: p}
			he.paths[k] = pc
		}
		pc.Count++
	}
}

const maxWSConns = 50

func (r *Recorder) addWSLocked(id int64, c models.WSConn) {
	l := append(r.ws[id], c)
	if len(l) > maxWSConns {
		l = l[len(l)-maxWSConns:]
	}
	r.ws[id] = l
}

// WebSockets returns the host's recent WebSocket connections, newest first. Caddy logs
// one when it closes (newer versions when it opens), with its client IP and duration.
func (r *Recorder) WebSockets(hostID int64) []models.WSConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.ws[hostID]
	out := make([]models.WSConn, 0, len(l))
	for i := len(l) - 1; i >= 0; i-- {
		out = append(out, l[i])
	}
	return out
}

func (r *Recorder) errsLocked(id int64) *hostErrors {
	he := r.errs[id]
	if he == nil {
		he = &hostErrors{paths: map[string]*PathCount{}}
		r.errs[id] = he
	}
	return he
}

func parseNum(s string) float64 {
	n := 0.0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			break
		}
		n = n*10 + float64(ch-'0')
	}
	return n
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// AddHealth records one health check result in the current minute.
func (r *Recorder) AddHealth(hostID int64, ok bool, ms float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := [2]int64{hostID, Align(ResMinute, time.Now()).Unix()}
	row := r.pending[key]
	if row == nil {
		row = &database.StatRow{HostID: hostID, Res: ResMinute, TS: key[1]}
		r.pending[key] = row
	}
	if ok {
		row.HcOK++
		row.HcMsSum += ms
	} else {
		row.HcFail++
	}
}

// Flush writes pending counts to the database. Only one flush runs at a time, and when
// the write fails (for example the database is locked) the counts go back into the
// pending set so the next flush stores them instead of losing them.
func (r *Recorder) Flush() error {
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	r.mu.Lock()
	if len(r.pending) == 0 {
		r.mu.Unlock()
		return nil
	}
	rows := make([]database.StatRow, 0, len(r.pending))
	for _, row := range r.pending {
		rows = append(rows, *row)
	}
	r.pending = map[[2]int64]*database.StatRow{}
	r.mu.Unlock()
	err := r.db.AddStats(rows)
	if err != nil {
		r.requeue(rows)
	}
	return err
}

// requeue adds rows that could not be written back into the pending counts.
func (r *Recorder) requeue(rows []database.StatRow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range rows {
		key := [2]int64{x.HostID, x.TS}
		row := r.pending[key]
		if row == nil {
			c := x
			r.pending[key] = &c
			continue
		}
		row.Requests += x.Requests
		row.S2xx += x.S2xx
		row.S3xx += x.S3xx
		row.S4xx += x.S4xx
		row.S5xx += x.S5xx
		row.Dropped += x.Dropped
		row.BytesOut += x.BytesOut
		row.BytesIn += x.BytesIn
		row.DurSumMs += x.DurSumMs
		if x.DurMaxMs > row.DurMaxMs {
			row.DurMaxMs = x.DurMaxMs
		}
		row.HcOK += x.HcOK
		row.HcFail += x.HcFail
		row.HcMsSum += x.HcMsSum
		row.WSReqs += x.WSReqs
		row.DownReqs += x.DownReqs
	}
}

// Run flushes every 5 seconds and condenses hourly (when enabled) until stop closes.
func (r *Recorder) Run(stop <-chan struct{}) {
	flush := time.NewTicker(5 * time.Second)
	defer flush.Stop()
	condense := time.NewTicker(time.Hour)
	defer condense.Stop()
	go func() {
		time.Sleep(2 * time.Minute)
		if s := r.db.GetStatsSettings(); s.AutoCondense {
			_, _ = r.Condense(s)
		}
	}()
	for {
		select {
		case <-stop:
			_ = r.Flush()
			return
		case <-flush.C:
			_ = r.Flush()
		case <-condense.C:
			if s := r.db.GetStatsSettings(); s.AutoCondense {
				_ = r.Flush()
				_, _ = r.Condense(s)
			}
		}
	}
}

// CondenseResult reports what Condense changed.
type CondenseResult struct {
	MinutesToHours int `json:"minutes_to_hours"`
	HoursToDays    int `json:"hours_to_days"`
	DaysToWeeks    int `json:"days_to_weeks"`
	WeeksDeleted   int `json:"weeks_deleted"`
}

// Condense rolls rows older than each retention into the next coarser resolution.
// Totals never change; only the detail of old periods is reduced.
func (r *Recorder) Condense(s models.StatsSettings) (CondenseResult, error) {
	s = s.Normalized()
	now := time.Now()
	var res CondenseResult
	var err error
	// Cut-offs are aligned to the target bucket so a partly condensed bucket never exists.
	cut := Align(ResHour, now.Add(-time.Duration(s.KeepMinutesHours)*time.Hour))
	if res.MinutesToHours, err = r.db.CondenseStats(ResMinute, ResHour, cut.Unix(), func(ts int64) int64 { return Align(ResHour, time.Unix(ts, 0)).Unix() }); err != nil {
		return res, err
	}
	cut = Align(ResDay, now.AddDate(0, 0, -s.KeepHoursDays))
	if res.HoursToDays, err = r.db.CondenseStats(ResHour, ResDay, cut.Unix(), func(ts int64) int64 { return Align(ResDay, time.Unix(ts, 0)).Unix() }); err != nil {
		return res, err
	}
	// Minutes that were never condensed into hours but are older than the day cut also go to days.
	if n, err := r.db.CondenseStats(ResMinute, ResDay, cut.Unix(), func(ts int64) int64 { return Align(ResDay, time.Unix(ts, 0)).Unix() }); err == nil {
		res.HoursToDays += n
	}
	cut = Align(ResWeek, now.AddDate(0, 0, -s.KeepDaysDays))
	if res.DaysToWeeks, err = r.db.CondenseStats(ResDay, ResWeek, cut.Unix(), func(ts int64) int64 { return Align(ResWeek, time.Unix(ts, 0)).Unix() }); err != nil {
		return res, err
	}
	for _, from := range []string{ResHour, ResMinute} {
		if n, err := r.db.CondenseStats(from, ResWeek, cut.Unix(), func(ts int64) int64 { return Align(ResWeek, time.Unix(ts, 0)).Unix() }); err == nil {
			res.DaysToWeeks += n
		}
	}
	if s.KeepWeeksDays > 0 {
		if res.WeeksDeleted, err = r.db.DeleteStatsBefore(now.AddDate(0, 0, -s.KeepWeeksDays).Unix()); err != nil {
			return res, err
		}
	}
	return res, nil
}

// Bucket is one point of a history chart.
type Bucket struct {
	T        time.Time `json:"t"`
	Requests int64     `json:"requests"`
	S2xx     int64     `json:"s2xx"`
	S3xx     int64     `json:"s3xx"`
	S4xx     int64     `json:"s4xx"`
	S5xx     int64     `json:"s5xx"`
	Dropped  int64     `json:"dropped"`
	BytesOut int64     `json:"bytes_out"`
	BytesIn  int64     `json:"bytes_in"`
	AvgMs    float64   `json:"avg_ms"`
	MaxMs    float64   `json:"max_ms"`
	HcOK     int64     `json:"hc_ok"`
	HcFail   int64     `json:"hc_fail"`
	HcAvgMs  float64   `json:"hc_avg_ms"`
	DownReqs int64     `json:"down_reqs"` // requests while the backend was down (not counted as errors)
	WSReqs   int64     `json:"ws_reqs"`   // WebSocket connections (not in the response times)
	Uptime   *float64  `json:"uptime"`    // percent of passing health checks (nil = no checks)
	durSum   float64
	hcMs     float64
}

func (b *Bucket) finish() {
	if n := b.Requests - b.WSReqs; n > 0 {
		b.AvgMs = b.durSum / float64(n)
	}
	if n := b.HcOK + b.HcFail; n > 0 {
		u := float64(b.HcOK) * 100 / float64(n)
		b.Uptime = &u
	}
	if b.HcOK > 0 {
		b.HcAvgMs = b.hcMs / float64(b.HcOK)
	}
}

// Ranges a chart can show: resolution and number of buckets.
var Ranges = map[string]struct {
	Res   string
	Count int
}{
	"hour":    {ResMinute, 60},
	"day":     {ResHour, 24},
	"quarter": {ResDay, 92},
	"years":   {ResWeek, 105},
}

// History returns the buckets of a range for one host (0 = every host).
func (r *Recorder) History(hostID int64, rng string) ([]Bucket, Bucket, error) {
	spec, ok := Ranges[rng]
	if !ok {
		spec = Ranges["day"]
	}
	_ = r.Flush()
	now := time.Now()
	last := Align(spec.Res, now)
	start := last
	for i := 1; i < spec.Count; i++ {
		start = Align(spec.Res, start.Add(-time.Second))
	}
	rows, err := r.db.StatsSince(hostID, start.Unix())
	if err != nil {
		return nil, Bucket{}, err
	}
	var buckets []Bucket
	index := map[int64]int{}
	for t := start; !t.After(last); t = Next(spec.Res, t) {
		index[t.Unix()] = len(buckets)
		buckets = append(buckets, Bucket{T: t})
	}
	var total Bucket
	total.T = start
	for _, row := range rows {
		k := Align(spec.Res, time.Unix(row.TS, 0)).Unix()
		i, ok := index[k]
		if !ok {
			continue
		}
		for _, b := range []*Bucket{&buckets[i], &total} {
			b.Requests += row.Requests
			b.S2xx += row.S2xx
			b.S3xx += row.S3xx
			b.S4xx += row.S4xx
			b.S5xx += row.S5xx
			b.Dropped += row.Dropped
			b.BytesOut += row.BytesOut
			b.BytesIn += row.BytesIn
			b.durSum += row.DurSumMs
			if row.DurMaxMs > b.MaxMs {
				b.MaxMs = row.DurMaxMs
			}
			b.HcOK += row.HcOK
			b.HcFail += row.HcFail
			b.hcMs += row.HcMsSum
			b.DownReqs += row.DownReqs
			b.WSReqs += row.WSReqs
		}
	}
	for i := range buckets {
		buckets[i].finish()
	}
	total.finish()
	return buckets, total, nil
}

// Errors returns recent error-log messages (newest first) and the most common error paths.
func (r *Recorder) Errors(hostID int64) ([]RecentError, []PathCount) {
	r.mu.Lock()
	defer r.mu.Unlock()
	he := r.errs[hostID]
	recent := []RecentError{}
	paths := []PathCount{}
	if he == nil {
		return recent, paths
	}
	for i := len(he.recent) - 1; i >= 0; i-- {
		recent = append(recent, he.recent[i])
	}
	for _, p := range he.paths {
		paths = append(paths, *p)
	}
	sort.Slice(paths, func(i, j int) bool { return paths[i].Count > paths[j].Count })
	if len(paths) > 15 {
		paths = paths[:15]
	}
	return recent, paths
}

// ClearErrors forgets the in-memory error lists of a host.
func (r *Recorder) ClearErrors(hostID int64) {
	r.mu.Lock()
	delete(r.errs, hostID)
	r.mu.Unlock()
}

// The SSH tunnel's history is kept in the same table under negative ids, so it is
// condensed and trimmed like the hosts' history. Columns are reused:
// requests = connections, bytes_in/out = traffic, hc_* = round-trip checks (with
// dur_max_ms = slowest check), s2xx / s5xx = seconds connected / disconnected while on.
const TunnelID int64 = -1

// TunnelPortID is the id of one forwarded port's history.
func TunnelPortID(port int) int64 { return -100000 - int64(port) }

func (r *Recorder) rowLocked(id int64) *database.StatRow {
	key := [2]int64{id, Align(ResMinute, time.Now()).Unix()}
	row := r.pending[key]
	if row == nil {
		row = &database.StatRow{HostID: id, Res: ResMinute, TS: key[1]}
		r.pending[key] = row
	}
	return row
}

// TunnelTraffic adds connections and bytes of one forwarded port.
func (r *Recorder) TunnelTraffic(port int, conns, in, out int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range []int64{TunnelID, TunnelPortID(port)} {
		row := r.rowLocked(id)
		row.Requests += conns
		row.BytesIn += in
		row.BytesOut += out
	}
}

// TunnelCheck records one round-trip check through the tunnel.
func (r *Recorder) TunnelCheck(ok bool, ms float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.rowLocked(TunnelID)
	if ok {
		row.HcOK++
		row.HcMsSum += ms
		if ms > row.DurMaxMs {
			row.DurMaxMs = ms
		}
	} else {
		row.HcFail++
	}
}

// TunnelState adds seconds connected and disconnected (while the tunnel is on).
func (r *Recorder) TunnelState(upSec, downSec int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.rowLocked(TunnelID)
	row.S2xx += upSec
	row.S5xx += downSec
}
