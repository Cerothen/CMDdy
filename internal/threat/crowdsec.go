package threat

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CrowdSec talks to the CrowdSec Local API (LAPI). The bouncer API key gives read-only
// lookups; a machine (watcher) login is needed to list, add and delete decisions, the
// same way `cscli decisions` does.
type CrowdSec struct {
	URL       string
	APIKey    string
	MachineID string
	Password  string

	mu     sync.Mutex
	token  string
	expiry time.Time
	http   *http.Client
}

// Decision is an active CrowdSec decision (usually a ban).
type Decision struct {
	ID       int64  `json:"id"`
	AlertID  int64  `json:"alert_id,omitempty"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Origin   string `json:"origin"`
	Scenario string `json:"scenario"`
	Duration string `json:"duration"` // time left, e.g. 3h59m12s
	Until    string `json:"until,omitempty"`
	Country  string `json:"country,omitempty"`
	AS       string `json:"as,omitempty"`
	Created  string `json:"created_at,omitempty"`
	Events   int    `json:"events,omitempty"`
}

var clients sync.Map // url+key+machine -> *CrowdSec (keeps login tokens)

// userAgent is sent on every LAPI request. CrowdSec refuses a watcher login unless the
// User-Agent is exactly "name/version" (one slash), reporting it as a bad password.
var userAgent = "cmddy/dev"

// SetVersion sets the version reported in the User-Agent sent to CrowdSec.
func SetVersion(v string) {
	v = strings.NewReplacer("/", "-", " ", "-").Replace(strings.TrimSpace(v))
	if v == "" {
		v = "dev"
	}
	userAgent = "cmddy/" + v
}

// NewCrowdSec returns a (cached) client for the given settings.
func NewCrowdSec(apiURL, apiKey, machineID, password string) *CrowdSec {
	apiURL = strings.TrimRight(strings.TrimSpace(apiURL), "/")
	if apiURL == "" {
		apiURL = "http://127.0.0.1:8080"
	}
	k := apiURL + "|" + apiKey + "|" + machineID + "|" + password
	if c, ok := clients.Load(k); ok {
		return c.(*CrowdSec)
	}
	c := &CrowdSec{URL: apiURL, APIKey: apiKey, MachineID: machineID, Password: password, http: &http.Client{Timeout: 15 * time.Second}}
	clients.Store(k, c)
	return c
}

// CanManage reports whether machine credentials are set.
func (c *CrowdSec) CanManage() bool { return c.MachineID != "" && c.Password != "" }

func (c *CrowdSec) do(ctx context.Context, method, path string, body interface{}, auth string, out interface{}) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch auth {
	case "key":
		req.Header.Set("X-Api-Key", c.APIKey)
	case "machine":
		tok, err := c.login(ctx)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("CrowdSec Local API unreachable at %s: %w", c.URL, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	msg := strings.TrimSpace(string(data))
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(data, &e) == nil && e.Message != "" {
		msg = e.Message
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		if auth == "machine" || auth == "login" {
			c.mu.Lock()
			c.token = ""
			c.mu.Unlock()
			return fmt.Errorf("CrowdSec refused the machine login (HTTP %d %s): check the machine ID and password", resp.StatusCode, msg)
		}
		return fmt.Errorf("CrowdSec refused the bouncer API key (HTTP %d %s)", resp.StatusCode, msg)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("CrowdSec %s %s: HTTP %d %s", method, path, resp.StatusCode, msg)
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 && string(bytes.TrimSpace(data)) != "null" {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (c *CrowdSec) login(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.token != "" && time.Until(c.expiry) > time.Minute {
		t := c.token
		c.mu.Unlock()
		return t, nil
	}
	c.mu.Unlock()
	if !c.CanManage() {
		return "", fmt.Errorf("set a CrowdSec machine ID and password to manage decisions")
	}
	var res struct {
		Token  string `json:"token"`
		Expire string `json:"expire"`
	}
	body := map[string]interface{}{"machine_id": c.MachineID, "password": c.Password, "scenarios": []string{}}
	if err := c.do(ctx, http.MethodPost, "/v1/watchers/login", body, "login", &res); err != nil {
		return "", err
	}
	if res.Token == "" {
		return "", fmt.Errorf("CrowdSec login returned no token")
	}
	exp, err := time.Parse(time.RFC3339, res.Expire)
	if err != nil {
		exp = time.Now().Add(30 * time.Minute)
	}
	c.mu.Lock()
	c.token, c.expiry = res.Token, exp
	c.mu.Unlock()
	return res.Token, nil
}

// Ping checks the bouncer key (and the machine login when configured).
func (c *CrowdSec) Ping(ctx context.Context) (bouncerOK, machineOK bool, err error) {
	if c.APIKey != "" {
		if err = c.do(ctx, http.MethodGet, "/v1/decisions?ip=127.0.0.1", nil, "key", nil); err != nil {
			return false, false, err
		}
		bouncerOK = true
	}
	if c.CanManage() {
		if _, err = c.login(ctx); err != nil {
			return bouncerOK, false, err
		}
		machineOK = true
	}
	return bouncerOK, machineOK, nil
}

// Lookup returns the decisions for one IP (bouncer key; read-only).
func (c *CrowdSec) Lookup(ctx context.Context, ip string) ([]Decision, error) {
	var out []Decision
	err := c.do(ctx, http.MethodGet, "/v1/decisions?ip="+url.QueryEscape(ip), nil, "key", &out)
	return out, err
}

type alert struct {
	ID        int64  `json:"id"`
	Scenario  string `json:"scenario"`
	CreatedAt string `json:"created_at"`
	Events    int    `json:"events_count"`
	Source    struct {
		Value  string `json:"value"`
		CN     string `json:"cn"`
		ASName string `json:"as_name"`
	} `json:"source"`
	Decisions []Decision `json:"decisions"`
}

// Decisions lists active decisions from local detections and manual bans (not the
// community blocklist), newest first.
func (c *CrowdSec) Decisions(ctx context.Context, limit int) ([]Decision, error) {
	var alerts []alert
	q := fmt.Sprintf("/v1/alerts?has_active_decision=true&include_capi=false&limit=%d", limit)
	if err := c.do(ctx, http.MethodGet, q, nil, "machine", &alerts); err != nil {
		return nil, err
	}
	var out []Decision
	for _, a := range alerts {
		for _, d := range a.Decisions {
			d.AlertID = a.ID
			if d.Scenario == "" {
				d.Scenario = a.Scenario
			}
			d.Country, d.AS, d.Created, d.Events = a.Source.CN, a.Source.ASName, a.CreatedAt, a.Events
			out = append(out, d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return out, nil
}

// DeleteIP removes every decision for ip (unban).
func (c *CrowdSec) DeleteIP(ctx context.Context, ip string) (int, error) {
	var res struct {
		NbDeleted string `json:"nbDeleted"`
	}
	if err := c.do(ctx, http.MethodDelete, "/v1/decisions?ip="+url.QueryEscape(ip), nil, "machine", &res); err != nil {
		return 0, err
	}
	n, _ := strconv.Atoi(res.NbDeleted) // count is informational; 0 if unparsable
	return n, nil
}

// DeleteDecision removes one decision.
func (c *CrowdSec) DeleteDecision(ctx context.Context, id int64) error {
	return c.do(ctx, http.MethodDelete, fmt.Sprintf("/v1/decisions/%d", id), nil, "machine", nil)
}

// Ban adds a manual ban decision for an IP or range, like `cscli decisions add`.
func (c *CrowdSec) Ban(ctx context.Context, value, duration, reason string) error {
	value = strings.TrimSpace(value)
	scope := "Ip"
	if strings.Contains(value, "/") {
		if _, _, err := net.ParseCIDR(value); err != nil {
			return fmt.Errorf("%q is not an IP address or range", value)
		}
		scope = "Range"
	} else if net.ParseIP(value) == nil {
		return fmt.Errorf("%q is not an IP address or range", value)
	}
	if _, err := time.ParseDuration(duration); err != nil {
		return fmt.Errorf("invalid duration %q (use e.g. 4h, 30m, 168h)", duration)
	}
	if reason == "" {
		reason = "manual ban from CMDdy"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	scenario := "manual 'ban' from 'cmddy'"
	a := map[string]interface{}{
		"scenario": scenario, "scenario_hash": "", "scenario_version": "", "message": reason,
		"events_count": 1, "start_at": now, "stop_at": now, "capacity": 0, "leakspeed": "0", "simulated": false,
		"events": []interface{}{},
		"source": map[string]interface{}{"scope": scope, "value": value, "ip": strings.Split(value, "/")[0]},
		"decisions": []map[string]interface{}{{
			"type": "ban", "duration": duration, "scope": scope, "value": value, "origin": "cscli", "scenario": reason,
		}},
	}
	return c.do(ctx, http.MethodPost, "/v1/alerts", []interface{}{a}, "machine", nil)
}
