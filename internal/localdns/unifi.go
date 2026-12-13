package localdns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

// UniFi Network: DNS records, the static-dns API used by the
// Network app. Works on UniFi OS consoles (UDM, UCG, Cloud Key Gen2+, UNVR: paths under
// /proxy/network) and on the self-hosted Network Server (no prefix, usually port 8443).
// Sign-in with an API key (UniFi OS, Network 9 or newer) or a local admin's username and
// password (UniFi OS /api/auth/login, or the controller's /api/login).
func init() {
	register(&Provider{Key: "unifi", Label: "UniFi Network", URLExample: "https://192.168.1.1",
		Info: "Uses DNS records (Settings > Routing > DNS, or Policy Engine on newer versions) on a UniFi OS console (Dream Machine, Cloud Gateway, Cloud Key) or a self-hosted UniFi Network Server (usually https://host:8443). UniFi Network 8.2 or newer.",
		Fields: []Field{
			{Key: "auth", Label: "Sign In With", Type: "select", Default: "api_key",
				Options: [][2]string{{"api_key", "API Key"}, {"password", "Username and Password"}},
				Info:    "API keys work on UniFi OS consoles with UniFi Network 9 or newer (Settings > Control Plane > Integrations). Older consoles and self-hosted Network Servers need a local admin account without two-factor sign-in."},
			{Key: "api_key", Label: "API Key", Type: "password", Required: true, When: "auth=api_key"},
			{Key: "username", Label: "Username", Type: "text", Required: true, When: "auth=password"},
			{Key: "password", Label: "Password", Type: "password", Required: true, When: "auth=password"},
			{Key: "site", Label: "Site", Type: "text", Default: "default", Info: "The site's short name, as in the address bar (/manage/<site>/...). The first site is \"default\"."},
			skipTLSField,
		},
		newClient: func(base string, cfg map[string]string, hc *http.Client) Client {
			jar, _ := cookiejar.New(nil)
			c := *hc
			c.Jar = jar
			return &unifi{base: base, hc: &c, cfg: cfg}
		}})
}

type unifi struct {
	base string
	hc   *http.Client
	cfg  map[string]string

	mu       sync.Mutex
	ready    bool
	prefix   string // "/proxy/network" on UniFi OS, "" on a Network Server
	hdr      http.Header
	loggedIn bool
}

// session signs in (once) and works out where the Network API lives.
func (u *unifi) session(ctx context.Context) (string, http.Header, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ready {
		return u.prefix, u.hdr, nil
	}
	if u.cfg["auth"] == "password" {
		if err := u.login(ctx); err != nil {
			return "", nil, err
		}
	} else {
		key := u.cfg["api_key"]
		if key == "" {
			return "", nil, fmt.Errorf("UniFi: API Key is required")
		}
		u.hdr = http.Header{"X-Api-Key": {key}}
		// UniFi OS serves the Network app under /proxy/network; a Network Server at the root.
		u.prefix = "/proxy/network"
		err := call(ctx, u.hc, http.MethodGet, u.staticURL(""), u.hdr, nil, nil)
		if isStatus(err, http.StatusNotFound) {
			u.prefix = ""
			err = call(ctx, u.hc, http.MethodGet, u.staticURL(""), u.hdr, nil, nil)
		}
		if err != nil {
			return "", nil, u.explain(err)
		}
	}
	u.ready = true
	return u.prefix, u.hdr, nil
}

// login tries the UniFi OS sign-in, then the Network Server's.
func (u *unifi) login(ctx context.Context) error {
	if u.cfg["username"] == "" || u.cfg["password"] == "" {
		return fmt.Errorf("UniFi: Username and Password are required")
	}
	body := map[string]any{"username": u.cfg["username"], "password": u.cfg["password"], "remember": false}
	resp, err := u.post(ctx, "/api/auth/login", body)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		if resp, err = u.post(ctx, "/api/login", body); err != nil {
			return err
		}
		u.prefix = ""
	} else {
		u.prefix = "/proxy/network"
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest {
		return fmt.Errorf("UniFi refused the username or password (use a local admin without two-factor sign-in)")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("UniFi sign-in: HTTP %d", resp.StatusCode)
	}
	u.loggedIn = true
	u.hdr = http.Header{}
	// UniFi OS sends the CSRF token as a header; the Network Server as a cookie.
	csrf := resp.Header.Get("X-Csrf-Token")
	if csrf == "" {
		if base, err := url.Parse(u.base); err == nil {
			for _, ck := range u.hc.Jar.Cookies(base) {
				if ck.Name == "csrf_token" {
					csrf = ck.Value
				}
			}
		}
	}
	if csrf != "" {
		u.hdr.Set("X-Csrf-Token", csrf)
	}
	return nil
}

// post sends a JSON sign-in request and returns the response with its body drained.
func (u *unifi) post(ctx context.Context, path string, body any) (*http.Response, error) {
	resp, err := u.do(ctx, http.MethodPost, path, http.Header{}, body)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	resp.Body.Close()
	return resp, nil
}

func (u *unifi) do(ctx context.Context, method, path string, hdr http.Header, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.base+path, rd)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	return u.hc.Do(req)
}

func (u *unifi) site() string {
	if s := strings.TrimSpace(u.cfg["site"]); s != "" {
		return s
	}
	return "default"
}

func (u *unifi) staticURL(id string) string {
	p := u.base + u.prefix + "/v2/api/site/" + url.PathEscape(u.site()) + "/static-dns"
	if id != "" {
		p += "/" + url.PathEscape(id)
	}
	return p
}

func (u *unifi) explain(err error) error {
	switch {
	case isStatus(err, http.StatusUnauthorized), isStatus(err, http.StatusForbidden):
		return fmt.Errorf("UniFi refused the API key: %w", err)
	case isStatus(err, http.StatusNotFound):
		return fmt.Errorf("UniFi has no DNS records API here (check the URL and site; UniFi Network 8.2 or newer): %w", err)
	}
	return err
}

type unifiRecord struct {
	ID         string `json:"_id,omitempty"`
	Key        string `json:"key"`
	RecordType string `json:"record_type"`
	Value      string `json:"value"`
	Enabled    bool   `json:"enabled"`
	TTL        int    `json:"ttl"`
}

func (u *unifi) List(ctx context.Context, _ []string) ([]Record, error) {
	_, h, err := u.session(ctx)
	if err != nil {
		return nil, err
	}
	var rows []unifiRecord
	if err := call(ctx, u.hc, http.MethodGet, u.staticURL(""), h, nil, &rows); err != nil {
		return nil, u.explain(err)
	}
	out := []Record{}
	for _, r := range rows {
		v := strings.TrimSpace(r.Value)
		if (r.RecordType != "A" && r.RecordType != "AAAA") || RecordType(v) != r.RecordType {
			continue
		}
		out = append(out, Record{Host: strings.ToLower(strings.TrimSpace(r.Key)), Type: r.RecordType, Value: v, ID: r.ID})
	}
	return out, nil
}

func (u *unifi) Add(ctx context.Context, rec Record) (string, error) {
	_, h, err := u.session(ctx)
	if err != nil {
		return "", err
	}
	var r unifiRecord
	if err := call(ctx, u.hc, http.MethodPost, u.staticURL(""), h, unifiRecord{Key: rec.Host, RecordType: rec.Type, Value: rec.Value, Enabled: true}, &r); err != nil {
		return "", u.explain(err)
	}
	if r.ID == "" {
		return "", fmt.Errorf("UniFi did not return an id for %s", rec.Host)
	}
	return r.ID, nil
}

func (u *unifi) Delete(ctx context.Context, rec Record) error {
	if rec.ID == "" {
		return fmt.Errorf("no UniFi id for %s", rec.Host)
	}
	_, h, err := u.session(ctx)
	if err != nil {
		return err
	}
	err = call(ctx, u.hc, http.MethodDelete, u.staticURL(rec.ID), h, nil, nil)
	if isStatus(err, http.StatusNotFound) {
		return nil
	}
	return u.explain(err)
}

func (u *unifi) Apply(context.Context) error { return nil }

// Close signs out a username/password session.
func (u *unifi) Close(ctx context.Context) {
	u.mu.Lock()
	in, prefix, h := u.loggedIn, u.prefix, u.hdr
	u.loggedIn, u.ready = false, false
	u.mu.Unlock()
	if !in {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	path := "/api/logout"
	if prefix != "" {
		path = "/api/auth/logout"
	}
	if resp, err := u.do(ctx, http.MethodPost, path, h, map[string]any{}); err == nil {
		resp.Body.Close()
	}
}
