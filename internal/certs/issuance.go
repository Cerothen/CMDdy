package certs

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// IssuanceState is what Caddy last logged about getting a certificate for one name.
type IssuanceState struct {
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitempty"`
	LastSuccess time.Time `json:"last_success,omitempty"`
}

// Failing reports whether the last thing Caddy logged for the name is an error.
func (s IssuanceState) Failing() bool {
	return s.LastError != "" && !s.LastErrorAt.Before(s.LastSuccess)
}

// IssuanceLog follows Caddy's certificate loggers (tls.obtain, tls.renew,
// tls.issuance.*) in its output and keeps, per name, the last attempt, success and error,
// so the UI can say why a certificate is not issued or not renewing.
type IssuanceLog struct {
	mu     sync.Mutex
	byName map[string]*IssuanceState
	now    func() time.Time
}

// maxIssuanceNames bounds the memory a flood of names could take.
const maxIssuanceNames = 2000

// NewIssuanceLog returns an empty log.
func NewIssuanceLog() *IssuanceLog {
	return &IssuanceLog{byName: map[string]*IssuanceState{}, now: time.Now}
}

type caddyLogLine struct {
	Level      string          `json:"level"`
	TS         float64         `json:"ts"`
	Logger     string          `json:"logger"`
	Msg        string          `json:"msg"`
	Identifier string          `json:"identifier"`
	Error      string          `json:"error"`
	Problem    json.RawMessage `json:"problem"`
}

var bracketNameRe = regexp.MustCompile(`^\[([^\]\s]+)\]`)

// HandleLogLine is a supervisor line hook.
func (l *IssuanceLog) HandleLogLine(line string) {
	i := strings.IndexByte(line, '{')
	if i < 0 || !strings.Contains(line, `"logger":"tls`) {
		return
	}
	var e caddyLogLine
	if json.Unmarshal([]byte(line[i:]), &e) != nil || !strings.HasPrefix(e.Logger, "tls") {
		return
	}
	name := strings.ToLower(strings.TrimSpace(e.Identifier))
	if name == "" {
		if m := bracketNameRe.FindStringSubmatch(e.Error); m != nil {
			name = strings.ToLower(m[1])
		}
	}
	if name == "" {
		return
	}
	at := l.now()
	if e.TS > 0 {
		at = time.Unix(0, int64(e.TS*float64(time.Second)))
	}
	msg := strings.ToLower(e.Msg)
	switch {
	case strings.Contains(msg, "certificate obtained successfully"), strings.Contains(msg, "certificate renewed successfully"):
		l.update(name, func(s *IssuanceState) { s.LastSuccess = at })
	case e.Level == "error" || (e.Level == "warn" && e.Error != ""):
		text := e.Msg
		if d := problemDetail(e.Problem); d != "" {
			text += ": " + d
		} else if e.Error != "" {
			text += ": " + e.Error
		}
		l.update(name, func(s *IssuanceState) { s.LastError, s.LastErrorAt = text, at })
	case strings.Contains(msg, "obtaining certificate"), strings.Contains(msg, "renewing certificate"),
		strings.Contains(msg, "trying to solve challenge"):
		l.update(name, func(s *IssuanceState) { s.LastAttempt = at })
	}
}

func problemDetail(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var p struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return ""
	}
	if p.Detail != "" {
		return p.Detail
	}
	return p.Title
}

func (l *IssuanceLog) update(name string, fn func(*IssuanceState)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.byName[name]
	if s == nil {
		if len(l.byName) >= maxIssuanceNames {
			l.dropOldestLocked()
		}
		s = &IssuanceState{}
		l.byName[name] = s
	}
	fn(s)
}

func (l *IssuanceLog) dropOldestLocked() {
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(l.byName))
	for k, s := range l.byName {
		t := s.LastAttempt
		for _, x := range []time.Time{s.LastErrorAt, s.LastSuccess} {
			if x.After(t) {
				t = x
			}
		}
		all = append(all, kv{k, t})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, x := range all[:len(all)/4+1] {
		delete(l.byName, x.k)
	}
}

// Lookup returns the state for a hostname, falling back to the wildcard that covers it.
func (l *IssuanceLog) Lookup(hostname string) (IssuanceState, bool) {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	l.mu.Lock()
	defer l.mu.Unlock()
	if s, ok := l.byName[hostname]; ok {
		return *s, true
	}
	if i := strings.IndexByte(hostname, '.'); i > 0 {
		if s, ok := l.byName["*"+hostname[i:]]; ok {
			return *s, true
		}
	}
	return IssuanceState{}, false
}

var (
	urlRe   = regexp.MustCompile(`https?://[^\s"'<>]+`)
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	longRe  = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{32,}`)
)

// SanitizeIssuanceError makes a Caddy error safe to show: the given secrets (DNS provider
// credentials, also percent-encoded) are removed, URLs keep only scheme and host (ACME
// order and account URLs, keys in query strings), e-mail addresses and long tokens are
// hidden, control characters dropped, and the text is cut to 300 characters.
func SanitizeIssuanceError(msg string, secrets []string) string {
	for _, sec := range secrets {
		if len(sec) < 4 {
			continue
		}
		msg = strings.ReplaceAll(msg, sec, "[redacted]")
		if q := url.QueryEscape(sec); q != sec {
			msg = strings.ReplaceAll(msg, q, "[redacted]")
		}
	}
	msg = urlRe.ReplaceAllStringFunc(msg, func(s string) string {
		u, err := url.Parse(strings.TrimRight(s, ".,;:)"))
		if err != nil || u.Host == "" {
			return "[url]"
		}
		return u.Scheme + "://" + u.Host
	})
	msg = emailRe.ReplaceAllString(msg, "[email]")
	msg = longRe.ReplaceAllString(msg, "[redacted]")
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, msg)
	msg = strings.Join(strings.Fields(msg), " ")
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:299]) + "…"
	}
	return msg
}
