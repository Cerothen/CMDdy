package ddns

import (
	"context"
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

	"github.com/libdns/cloudflare"
	"github.com/libdns/desec"
	"github.com/libdns/digitalocean"
	"github.com/libdns/duckdns"
	"github.com/libdns/dynv6"
	"github.com/libdns/gandi"
	"github.com/libdns/hetzner/v2"
	"github.com/libdns/libdns"
	"github.com/libdns/namecheap"
	"github.com/libdns/ovh"
	"github.com/libdns/porkbun"
	"github.com/libdns/powerdns"
	"github.com/libdns/rfc2136"
	"github.com/libdns/route53"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/safehttp"
)

// setter is the part of a libdns provider an updater uses.
type setter interface {
	SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error)
}

// libdnsNew makes a provider per DNS-01 provider ID. Credentials use the same keys as
// the caddy-dns Caddyfile options, which the libdns JSON tags follow.
var libdnsNew = map[string]func() setter{
	"cloudflare":   func() setter { return &cloudflare.Provider{} },
	"desec":        func() setter { return &desec.Provider{} },
	"digitalocean": func() setter { return &digitalocean.Provider{} },
	"duckdns":      func() setter { return &duckdns.Provider{} },
	"dynv6":        func() setter { return &dynv6.Provider{} },
	"gandi":        func() setter { return &gandi.Provider{} },
	"hetzner":      func() setter { return &hetzner.Provider{} },
	"namecheap":    func() setter { return &namecheap.Provider{} },
	"ovh":          func() setter { return &ovh.Provider{} },
	"porkbun":      func() setter { return &porkbun.Provider{} },
	"powerdns":     func() setter { return &powerdns.Provider{} },
	"route53":      func() setter { return &route53.Provider{} },
	"rfc2136":      func() setter { return &rfc2136.Provider{} },
}

// renamed maps a Caddyfile option key to the libdns JSON key where they differ.
var renamed = map[string]map[string]string{"digitalocean": {"api_token": "auth_token"}}

// LibdnsProviders are the DNS hosts an updater can use, with their credential fields.
func LibdnsProviders() []models.DNSProvider {
	out := []models.DNSProvider{}
	for _, p := range models.DNSProviders {
		if libdnsNew[p.ID] != nil {
			out = append(out, p)
		}
	}
	return out
}

// HasLibdns reports whether a DNS-01 provider can be used by an updater.
func HasLibdns(id string) bool { return libdnsNew[id] != nil }

// MethodFields are the settings of the static-only methods.
var MethodFields = map[string][]models.DNSField{
	models.DDNSMethodDynDNS2: {
		{Key: "server", Label: "Server URL", Optional: true},
		{Key: "username", Label: "Username"},
		{Key: "password", Label: "Password", Secret: true},
	},
	models.DDNSMethodHTTP: {
		{Key: "url", Label: "URL"},
		{Key: "method", Label: "Method", Optional: true},
		{Key: "headers", Label: "Headers", Optional: true, Secret: true},
		{Key: "body", Label: "Body", Optional: true},
	},
}

// DefaultDynDNS2Server is used when no server is set (No-IP).
const DefaultDynDNS2Server = "https://dynupdate.no-ip.com"

// Target is what one update sets.
type Target struct {
	Zone    string
	TTL     int
	Records []models.DDNSRecord
	IPv4    string
	IPv6    string
}

func (t Target) ip(rtype string) (netip.Addr, error) {
	s := t.IPv4
	if rtype == "AAAA" {
		s = t.IPv6
	}
	if s == "" {
		return netip.Addr{}, fmt.Errorf("no public IPv%s address known for the %s records", map[string]string{"A": "4", "AAAA": "6"}[rtype], rtype)
	}
	return netip.ParseAddr(s)
}

// Update sets the records of one updater. creds are its credentials (from Certificates
// or static) and provider its libdns provider.
func Update(ctx context.Context, method, provider string, creds map[string]string, t Target) error {
	switch method {
	case models.DDNSMethodLibdns:
		return updateLibdns(ctx, provider, creds, t)
	case models.DDNSMethodDynDNS2:
		return updateDynDNS2(ctx, creds, t)
	case models.DDNSMethodHTTP:
		return updateHTTP(ctx, creds, t)
	}
	return fmt.Errorf("unknown method %q", method)
}

func newLibdns(provider string, creds map[string]string) (setter, error) {
	mk := libdnsNew[provider]
	if mk == nil {
		return nil, fmt.Errorf("%s can't be used for dynamic DNS", provider)
	}
	m := map[string]string{}
	for k, v := range creds {
		if nk, ok := renamed[provider][k]; ok {
			k = nk
		}
		if v != "" {
			m[k] = v
		}
	}
	raw, _ := json.Marshal(m)
	p := mk()
	if err := json.Unmarshal(raw, p); err != nil {
		return nil, fmt.Errorf("credentials: %v", err)
	}
	return p, nil
}

// FQDNZone returns the zone with its trailing dot.
func FQDNZone(z string) string { return strings.TrimSuffix(strings.TrimSpace(z), ".") + "." }

func updateLibdns(ctx context.Context, provider string, creds map[string]string, t Target) error {
	p, err := newLibdns(provider, creds)
	if err != nil {
		return err
	}
	zone := FQDNZone(t.Zone)
	recs := make([]libdns.Record, 0, len(t.Records))
	for _, r := range t.Records {
		ip, err := t.ip(r.Type)
		if err != nil {
			return err
		}
		recs = append(recs, libdns.Address{Name: libdns.RelativeName(r.Name, zone), TTL: time.Duration(t.TTL) * time.Second, IP: ip})
	}
	_, err = p.SetRecords(ctx, zone, recs)
	return err
}

func httpClient() *http.Client { return safehttp.Client(30 * time.Second) }

func readBody(resp *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	return strings.TrimSpace(string(b))
}

// updateDynDNS2 uses the DynDNS2 protocol: GET /nic/update with basic auth; each answer
// line is "good <ip>" or "nochg <ip>" on success.
func updateDynDNS2(ctx context.Context, creds map[string]string, t Target) error {
	server := strings.TrimRight(strings.TrimSpace(creds["server"]), "/")
	if server == "" {
		server = DefaultDynDNS2Server
	}
	names := map[string]bool{}
	want6 := false
	for _, r := range t.Records {
		names[r.Name] = true
		want6 = want6 || r.Type == "AAAA"
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	q := url.Values{"hostname": {strings.Join(list, ",")}}
	if t.IPv4 != "" {
		q.Set("myip", t.IPv4)
	}
	if want6 {
		if t.IPv6 == "" {
			return errors.New("no public IPv6 address known for the AAAA records")
		}
		q.Set("myipv6", t.IPv6)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"/nic/update?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(creds["username"], creds["password"])
	req.Header.Set("User-Agent", "CMDdy-DDNS/1.0")
	resp, err := httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body := readBody(resp)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, trimShow(body))
	}
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] != "good" && f[0] != "nochg" {
			return fmt.Errorf("the server answered %q", trimShow(line))
		}
	}
	return nil
}

// updateHTTP calls a custom URL. {ip}, {ip4}, {ip6}, {hostname} and {type} are filled in;
// with {hostname} in the URL or body it is called once per record.
func updateHTTP(ctx context.Context, creds map[string]string, t Target) error {
	tmplURL, body := strings.TrimSpace(creds["url"]), creds["body"]
	method := strings.ToUpper(strings.TrimSpace(creds["method"]))
	if method == "" {
		method = http.MethodGet
	}
	type call struct{ host, typ, ip string }
	calls := []call{{ip: firstNonEmpty(t.IPv4, t.IPv6)}}
	if strings.Contains(tmplURL+body, "{hostname}") || strings.Contains(tmplURL+body, "{type}") {
		calls = calls[:0]
		for _, r := range t.Records {
			ip, err := t.ip(r.Type)
			if err != nil {
				return err
			}
			calls = append(calls, call{r.Name, r.Type, ip.String()})
		}
	}
	for _, c := range calls {
		fill := func(s string, esc func(string) string) string {
			return strings.NewReplacer("{ip}", esc(c.ip), "{ip4}", esc(t.IPv4), "{ip6}", esc(t.IPv6), "{hostname}", esc(c.host), "{type}", esc(c.typ)).Replace(s)
		}
		u := fill(tmplURL, url.QueryEscape)
		var rd io.Reader
		if method != http.MethodGet && body != "" {
			rd = strings.NewReader(fill(body, func(s string) string { return s }))
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(creds["headers"], "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) != "" {
				req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		resp, err := httpClient().Do(req)
		if err != nil {
			return err
		}
		text := readBody(resp)
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, trimShow(text))
		}
	}
	return nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
