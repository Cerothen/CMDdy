// Package waflog reads the Coraza web application firewall's lines from Caddy's output
// and groups them into one event per request, so the UI can explain why a request was
// blocked (or would have been, in detection mode) and offer a narrow rule exclusion.
package waflog

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RuleHit is one rule that matched a request.
type RuleHit struct {
	ID       int    `json:"id"`
	Msg      string `json:"msg"`
	Data     string `json:"data,omitempty"`
	Severity string `json:"severity,omitempty"`
	File     string `json:"file,omitempty"`
	Category string `json:"category,omitempty"`
	// Variable is the request part that matched (ARGS:q, REQUEST_COOKIES:sid…), when known.
	Variable string `json:"variable,omitempty"`
	// Scoring is false for the Core Rule Set's evaluation rules (949xxx, 959xxx, 980xxx),
	// which only total the score of the others.
	Scoring bool `json:"scoring"`
}

// Event is one request the firewall scored.
type Event struct {
	UniqueID string    `json:"unique_id"`
	Time     time.Time `json:"time"`
	ClientIP string    `json:"client_ip"`
	URI      string    `json:"uri"`
	HostID   int64     `json:"host_id"` // 0 when the host marker was not seen
	Blocked  bool      `json:"blocked"`
	Score    int       `json:"score"`
	Rules    []RuleHit `json:"rules"`
}

// Path is the request path without the query string.
func (e Event) Path() string {
	p := e.URI
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return p
}

// Log keeps the most recent events in memory.
type Log struct {
	mu        sync.Mutex
	events    map[string]*Event
	order     []string
	max       int
	markerID  int
	markerMsg string
	now       func() time.Time
}

// New returns a log that keeps up to max events. markerID and markerPrefix identify the
// rule CMDdy adds to each host's firewall to tag scored requests with the host's id.
func New(max, markerID int, markerPrefix string) *Log {
	if max <= 0 {
		max = 500
	}
	return &Log{events: map[string]*Event{}, max: max, markerID: markerID, markerMsg: markerPrefix, now: time.Now}
}

var (
	fieldRe     = regexp.MustCompile(`\[([a-z_0-9]+) ("(?:[^"\\]|\\.)*")\]`)
	scoreRe     = regexp.MustCompile(`(?i)total score: (\d+)|score (\d+)`)
	variableRe  = regexp.MustCompile(`found within ([A-Z_]+(?::[^\s:]+)?):`)
	crsFileRe   = regexp.MustCompile(`(?:REQUEST|RESPONSE)-(\d{3})-`)
	markerIDRe  = regexp.MustCompile(`(\d+)`)
	maxRulesPer = 40
)

// categories names the Core Rule Set files by number.
var categories = map[string]string{
	"901": "Initialization", "905": "Common exceptions", "911": "Method enforcement", "913": "Scanner detection",
	"920": "Protocol enforcement", "921": "Protocol attack", "922": "Multipart attack", "930": "Local file inclusion",
	"931": "Remote file inclusion", "932": "Remote code execution", "933": "PHP injection", "934": "Generic attack",
	"941": "Cross-site scripting (XSS)", "942": "SQL injection", "943": "Session fixation", "944": "Java attack",
	"949": "Blocking evaluation", "950": "Data leakage", "951": "SQL data leakage", "952": "Java data leakage",
	"953": "PHP data leakage", "954": "IIS data leakage", "955": "Web shell", "959": "Outbound blocking evaluation",
	"980": "Correlation",
}

// Category names the Core Rule Set group of a rule file such as
// @owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf.
func Category(file string) string {
	if m := crsFileRe.FindStringSubmatch(file); m != nil {
		return categories[m[1]]
	}
	return ""
}

type caddyLine struct {
	Logger string  `json:"logger"`
	Msg    string  `json:"msg"`
	TS     float64 `json:"ts"`
}

// HandleLogLine is a supervisor line hook.
func (l *Log) HandleLogLine(line string) {
	i := strings.IndexByte(line, '{')
	if i < 0 || !strings.Contains(line, `"logger":"http.handlers.waf"`) {
		return
	}
	var cl caddyLine
	if json.Unmarshal([]byte(line[i:]), &cl) != nil || cl.Logger != "http.handlers.waf" {
		return
	}
	at := l.now()
	if cl.TS > 0 {
		at = time.Unix(0, int64(cl.TS*float64(time.Second)))
	}
	l.Add(cl.Msg, at)
}

// Add parses one Coraza error-log message (ModSecurity format) into its request's event.
func (l *Log) Add(msg string, at time.Time) {
	f := parseFields(msg)
	uid := first(f["unique_id"])
	if uid == "" {
		return
	}
	id, _ := strconv.Atoi(first(f["id"]))
	text := first(f["msg"])

	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.events[uid]
	if e == nil {
		e = &Event{UniqueID: uid, Time: at, Rules: []RuleHit{}}
		l.events[uid] = e
		l.order = append(l.order, uid)
		if len(l.order) > l.max {
			delete(l.events, l.order[0])
			l.order = l.order[1:]
		}
	}
	if c := first(f["client"]); c != "" {
		e.ClientIP = c
	}
	if u := first(f["uri"]); u != "" {
		e.URI = u
	}
	if strings.Contains(msg, "Coraza: Access denied") || strings.Contains(msg, "Coraza: Access dropped") {
		e.Blocked = true
	}
	if m := scoreRe.FindStringSubmatch(text); m != nil && (id >= 949000 && id < 950000 || id == l.markerID) {
		n, _ := strconv.Atoi(m[1] + m[2])
		if n > e.Score {
			e.Score = n
		}
	}
	if id == l.markerID {
		if rest, ok := strings.CutPrefix(text, l.markerMsg); ok {
			if m := markerIDRe.FindString(rest); m != "" {
				e.HostID, _ = strconv.ParseInt(m, 10, 64)
			}
		}
		return
	}
	if len(e.Rules) >= maxRulesPer {
		return
	}
	file := first(f["file"])
	data := first(f["data"])
	hit := RuleHit{ID: id, Msg: text, Data: data, Severity: first(f["severity"]), File: file, Category: Category(file),
		Scoring: !(id >= 949000 && id < 950000 || id >= 959000 && id < 960000 || id >= 980000 && id < 981000)}
	if m := variableRe.FindStringSubmatch(data); m != nil {
		hit.Variable = m[1]
	}
	e.Rules = append(e.Rules, hit)
}

func parseFields(msg string) map[string][]string {
	out := map[string][]string{}
	for _, m := range fieldRe.FindAllStringSubmatch(msg, -1) {
		v, err := strconv.Unquote(m[2])
		if err != nil {
			v = strings.Trim(m[2], `"`)
		}
		out[m[1]] = append(out[m[1]], v)
	}
	return out
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// Filter limits List.
type Filter struct {
	HostID  int64 // 0: every host
	Blocked bool  // only blocked requests
	Limit   int
}

// List returns the events, newest first, that the filter and allow (host visibility) pass.
func (l *Log) List(f Filter, allow func(hostID int64) bool) []Event {
	l.mu.Lock()
	out := make([]Event, 0, len(l.order))
	for i := len(l.order) - 1; i >= 0; i-- {
		e := l.events[l.order[i]]
		if e == nil || (f.HostID != 0 && e.HostID != f.HostID) || (f.Blocked && !e.Blocked) {
			continue
		}
		if allow != nil && !allow(e.HostID) {
			continue
		}
		c := *e
		c.Rules = append([]RuleHit(nil), e.Rules...)
		out = append(out, c)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	l.mu.Unlock()
	return out
}

// Get returns one event.
func (l *Log) Get(uid string) (Event, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.events[uid]
	if !ok {
		return Event{}, false
	}
	c := *e
	c.Rules = append([]RuleHit(nil), e.Rules...)
	return c, true
}

// TopRules counts how often each scoring rule matched in the events.
func TopRules(events []Event, n int) []RuleCount {
	byID := map[int]*RuleCount{}
	for _, e := range events {
		seen := map[int]bool{}
		for _, r := range e.Rules {
			if !r.Scoring || seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			c := byID[r.ID]
			if c == nil {
				c = &RuleCount{ID: r.ID, Msg: r.Msg, Category: r.Category}
				byID[r.ID] = c
			}
			c.Count++
		}
	}
	out := make([]RuleCount, 0, len(byID))
	for _, c := range byID {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ID < out[j].ID
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// RuleCount is how many events a rule matched.
type RuleCount struct {
	ID       int    `json:"id"`
	Msg      string `json:"msg"`
	Category string `json:"category,omitempty"`
	Count    int    `json:"count"`
}

// SuggestPath proposes the path an exclusion should cover: the request's path, or the
// directory above it when the last segment looks like an id (so it would only match
// that one record).
func SuggestPath(path string) string {
	if path == "" || path[0] != '/' {
		return "/"
	}
	segs := strings.Split(path, "/")
	last := segs[len(segs)-1]
	if len(segs) > 2 && looksLikeID(last) {
		return strings.Join(segs[:len(segs)-1], "/") + "/"
	}
	return path
}

var hexRe = regexp.MustCompile(`^[0-9a-fA-F\-]{8,}$`)

func looksLikeID(s string) bool {
	if s == "" {
		return false
	}
	if _, err := strconv.ParseUint(s, 10, 64); err == nil {
		return true
	}
	return hexRe.MatchString(s) && strings.ContainsAny(s, "0123456789")
}
