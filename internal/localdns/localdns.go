// Package localdns keeps host overrides on LAN DNS servers (AdGuard Home, Pi-hole,
// OPNsense Unbound and Dnsmasq, Technitium, UniFi Network, OpenWrt) pointing CMDdy's hostnames at its LAN IP.
// It only ever changes or removes records it created (the ledger in the database).
package localdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Marker is written to the description / comment field of records where the server has one.
const Marker = "CMDdy"

// Record is one A or AAAA host override.
type Record struct {
	Host  string `json:"host"`
	Type  string `json:"type"`
	Value string `json:"value"`
	// ID is the server's own handle (OPNsense uuid, Pi-hole entry text...), if any.
	ID string `json:"-"`
}

// Client talks to one DNS server.
type Client interface {
	// List returns the server's A/AAAA overrides; providers that can't list everything
	// cheaply return only those for hosts.
	List(ctx context.Context, hosts []string) ([]Record, error)
	// Add creates rec and returns the server's handle for it.
	Add(ctx context.Context, rec Record) (string, error)
	// Delete removes rec (by ID when set).
	Delete(ctx context.Context, rec Record) error
	// Apply makes saved changes live (OPNsense reconfigure); a no-op elsewhere.
	Apply(ctx context.Context) error
	// Close ends the API session, if the server has one.
	Close(ctx context.Context)
}

// Field is one provider setting, rendered by the web UI like a notification field.
type Field struct {
	Key         string      `json:"key"`
	Label       string      `json:"label"`
	Type        string      `json:"type"` // text, password, select
	Required    bool        `json:"required,omitempty"`
	Placeholder string      `json:"placeholder,omitempty"`
	Info        string      `json:"info,omitempty"`
	Default     string      `json:"default,omitempty"`
	Options     [][2]string `json:"options,omitempty"`
	// When ("key=value") shows the field, and makes Required count, only while another
	// field has that value.
	When string `json:"when,omitempty"`
}

// shown reports whether f applies under the cleaned settings cfg.
func (f Field) shown(cfg map[string]string) bool {
	k, v, ok := strings.Cut(f.When, "=")
	return !ok || cfg[k] == v
}

// Provider is a kind of DNS server.
type Provider struct {
	Key        string  `json:"key"`
	Label      string  `json:"label"`
	Info       string  `json:"info,omitempty"`
	URLExample string  `json:"url_example"`
	Fields     []Field `json:"fields"`
	newClient  func(base string, cfg map[string]string, hc *http.Client) Client
	// Wildcards: the server can hold *.example.com records.
	Wildcards bool `json:"wildcards"`
	// wildcardAlone: the server refuses its whole configuration when a name under a
	// wildcard has a record of its own, so CMDdy never leaves both on it.
	wildcardAlone bool
	needsDomain   bool // the server stores host and domain apart, so a bare name can't be used
}

var providers = map[string]*Provider{}

func register(p *Provider) { providers[p.Key] = p }

// Providers returns every provider, sorted by label.
func Providers() []*Provider {
	out := make([]*Provider, 0, len(providers))
	for _, p := range providers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// ProviderByKey returns a provider, or nil.
func ProviderByKey(k string) *Provider { return providers[k] }

var skipTLSField = Field{Key: "skip_tls_verify", Label: "Skip TLS Verify", Type: "select", Default: "no",
	Options: [][2]string{{"no", "No"}, {"yes", "Yes"}}, Info: "Accept a self-signed certificate on an https:// URL. Only for servers on your own network."}

// Validate checks a server's settings and fills in field defaults.
func Validate(s *models.LocalDNSServer) error {
	p := providers[s.Provider]
	if p == nil {
		return fmt.Errorf("unknown provider %q", s.Provider)
	}
	if strings.TrimSpace(s.Name) == "" {
		s.Name = p.Label
	}
	s.URL = strings.TrimRight(strings.TrimSpace(s.URL), "/")
	u, err := url.Parse(s.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s: URL must be an http:// or https:// address", s.Name)
	}
	clean := map[string]string{}
	for _, f := range p.Fields {
		v := s.Config[f.Key]
		if f.Type != "password" {
			v = strings.TrimSpace(v)
		}
		if v == "" {
			v = f.Default
		}
		if f.Type == "select" && v != "" && !hasOption(f, v) {
			return fmt.Errorf("%s: %s has an unknown value", s.Name, f.Label)
		}
		clean[f.Key] = v
	}
	for _, f := range p.Fields {
		if f.Required && f.shown(clean) && strings.TrimSpace(clean[f.Key]) == "" {
			return fmt.Errorf("%s: %s is required", s.Name, f.Label)
		}
	}
	s.Config = clean
	if s.IPv4 = strings.TrimSpace(s.IPv4); s.IPv4 != "" && RecordType(s.IPv4) != "A" {
		return fmt.Errorf("%s: %q is not an IPv4 address", s.Name, s.IPv4)
	}
	if s.IPv6 = strings.TrimSpace(s.IPv6); s.IPv6 != "" && RecordType(s.IPv6) != "AAAA" {
		return fmt.Errorf("%s: %q is not an IPv6 address", s.Name, s.IPv6)
	}
	return nil
}

func hasOption(f Field, v string) bool {
	for _, o := range f.Options {
		if o[0] == v {
			return true
		}
	}
	return false
}

// NewClient returns a client for a saved server.
func NewClient(s models.LocalDNSServer) (Client, error) {
	p := providers[s.Provider]
	if p == nil {
		return nil, fmt.Errorf("unknown provider %q", s.Provider)
	}
	return p.newClient(strings.TrimRight(s.URL, "/"), s.Config, httpClient(s.Config["skip_tls_verify"] == "yes")), nil
}

// httpClient refuses redirects: an API answering with one is misconfigured, and
// following it could send credentials elsewhere.
func httpClient(skipVerify bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // LAN servers: never through an outbound proxy
	if skipVerify {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // opt-in per server for self-signed LAN certificates
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// RecordType returns A or AAAA for an IP address, or "" when v isn't one.
func RecordType(v string) string {
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" {
		return ""
	}
	if a.Is4() {
		return "A"
	}
	return "AAAA"
}

// basicAuth returns an Authorization header for HTTP basic auth.
func basicAuth(user, pass string) http.Header {
	return http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))}}
}

// splitFQDN splits a.b.c into "a" and "b.c".
func splitFQDN(h string) (string, string) {
	host, domain, _ := strings.Cut(h, ".")
	return host, domain
}

const maxBody = 16 << 20

type httpError struct {
	Status int
	Body   string
}

func (e *httpError) Error() string {
	msg := strings.TrimSpace(e.Body)
	if len(msg) > 200 {
		msg = msg[:200] + "..."
	}
	if msg == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, msg)
}

// call sends a request (body: nil, url.Values as a form, anything else as JSON) and
// decodes a JSON answer into out (when not nil).
func call(ctx context.Context, hc *http.Client, method, u string, hdr http.Header, body, out any) error {
	var rd io.Reader
	ctype := ""
	switch b := body.(type) {
	case nil:
	case url.Values:
		rd, ctype = strings.NewReader(b.Encode()), "application/x-www-form-urlencoded"
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			return err
		}
		rd, ctype = bytes.NewReader(raw), "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &httpError{Status: resp.StatusCode, Body: string(raw)}
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("unexpected answer from %s: %w", req.URL.Path, err)
	}
	return nil
}

func isStatus(err error, code int) bool {
	var he *httpError
	return errors.As(err, &he) && he.Status == code
}
