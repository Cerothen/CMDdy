package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestExtract(t *testing.T) {
	for _, c := range []struct {
		body    string
		l       models.DDNSLookup
		want    string
		wantErr bool
	}{
		{"203.0.113.7\n", models.DDNSLookup{Family: 4}, "203.0.113.7", false},
		{`{"ip":"203.0.113.8"}`, models.DDNSLookup{Family: 4}, "203.0.113.8", false},
		{`{"status":"success","query":"203.0.113.9"}`, models.DDNSLookup{Family: 4}, "203.0.113.9", false},
		{"<html>Your IP: 2001:db8::1 or 203.0.113.10</html>", models.DDNSLookup{Family: 4}, "203.0.113.10", false},
		{"<html>Your IP: 2001:db8::1 or 203.0.113.10</html>", models.DDNSLookup{Family: 6}, "2001:db8::1", false},
		{"fl=1\nip=203.0.113.11\nts=1", models.DDNSLookup{Family: 4, Extract: "regex", Pattern: `ip=(\S+)`}, "203.0.113.11", false},
		{"addr 203.0.113.12", models.DDNSLookup{Family: 4, Extract: "regex", Pattern: `\d+\.\d+\.\d+\.\d+`}, "203.0.113.12", false},
		{`{"data":{"results":[{"address":"203.0.113.13"}]}}`, models.DDNSLookup{Family: 4, Extract: "json", Pattern: "data.results.0.address"}, "203.0.113.13", false},
		{`{"data":{}}`, models.DDNSLookup{Family: 4, Extract: "json", Pattern: "data.ip"}, "", true},
		{"nothing here", models.DDNSLookup{Family: 4}, "", true},
		{"x", models.DDNSLookup{Family: 4, Extract: "regex", Pattern: "("}, "", true},
	} {
		got, err := Extract(c.body, c.l)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("Extract(%q, %+v) = %q, %v", c.body, c.l, got, err)
		}
	}
}

func TestCheckIP(t *testing.T) {
	if _, err := CheckIP("203.0.113.1", 4, false); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"192.168.1.1", "10.0.0.1", "100.64.1.1", "127.0.0.1", "169.254.1.1"} {
		if _, err := CheckIP(bad, 4, false); err == nil {
			t.Errorf("%s accepted as public", bad)
		}
		if _, err := CheckIP(bad, 4, true); err != nil {
			t.Errorf("%s refused with Allow Internal IPs: %v", bad, err)
		}
	}
	if _, err := CheckIP("fd00::1", 6, false); err == nil {
		t.Error("ULA accepted as public")
	}
	if _, err := CheckIP("203.0.113.1", 6, true); err == nil {
		t.Error("wrong family accepted")
	}
}

func TestHTTPLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Key") != "k" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		b, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{"wan":{"ip":"203.0.113.20"},"echo":"`+string(b)+`"}`)
	}))
	defer srv.Close()
	l := models.DDNSLookup{Name: "router", Kind: "http", Family: 4, URL: srv.URL, Method: http.MethodPost, Body: "hi",
		Headers: map[string]string{"X-Key": "k"}, Extract: "json", Pattern: "wan.ip", Timeout: 5}
	// The test server is on 127.0.0.1: refused unless internal addresses are allowed.
	if _, err := Lookup(context.Background(), l, nil); err == nil || !strings.Contains(err.Error(), "internal") {
		t.Fatalf("internal target: %v", err)
	}
	l.AllowInternal = true
	ans, err := Lookup(context.Background(), l, nil)
	if err != nil || ans.IP != "203.0.113.20" || !strings.Contains(ans.Raw, `"echo":"hi"`) {
		t.Fatalf("%+v %v", ans, err)
	}
	if err := ValidateLookup(&l); err != nil {
		t.Fatal(err)
	}
	l.Extract, l.Pattern = "regex", ""
	if err := ValidateLookup(&l); err == nil {
		t.Fatal("regex without a pattern accepted")
	}
}

type fakeTunnel struct {
	on   bool
	host string
	out  string
	err  error
	cmd  string
	win  string // output for the cmd /c fallback (a Windows server)
}

func (f *fakeTunnel) Enabled() bool { return f.on }
func (f *fakeTunnel) Host() string  { return f.host }
func (f *fakeTunnel) RunRemote(_ context.Context, cmd string) (string, error) {
	if strings.HasPrefix(cmd, "cmd /c ") {
		return f.win, nil
	}
	f.cmd = cmd
	return f.out, f.err
}

func TestTunnelLookup(t *testing.T) {
	l := models.DDNSLookup{Name: "SSH Tunnel End", Kind: "tunnel", Family: 4, URL: "https://api.ipify.org/?x='y'", Timeout: 5}
	tun := &fakeTunnel{on: true, host: "198.51.100.5", out: "203.0.113.30\n"}
	ans, err := Lookup(context.Background(), l, tun)
	if err != nil || ans.IP != "203.0.113.30" {
		t.Fatalf("%+v %v", ans, err)
	}
	for _, tool := range []string{"curl -fsS -4", "wget -qO- -4", "python3 -c", "python2 -c", "python -c", `'\''`} {
		if !strings.Contains(tun.cmd, tool) {
			t.Errorf("command lacks %q: %s", tool, tun.cmd)
		}
	}
	// No tool on the server: its own address stands in.
	tun.out, tun.err = "", errors.New("exit status 127")
	if ans, err = Lookup(context.Background(), l, tun); err != nil || ans.IP != "198.51.100.5" {
		t.Fatalf("fallback %+v %v", ans, err)
	}
	tun.on = false
	if _, err = Lookup(context.Background(), l, tun); err == nil {
		t.Fatal("disabled tunnel used")
	}
}

func TestTunnelLookupWindows(t *testing.T) {
	l := models.DDNSLookup{Name: "SSH Tunnel End", Kind: "tunnel", Family: 4, URL: "https://api.ipify.org/", Timeout: 5}
	tun := &fakeTunnel{on: true, host: "198.51.100.5", err: errors.New("'sh' is not recognized"), win: "203.0.113.31\r\n"}
	ans, err := Lookup(context.Background(), l, tun)
	if err != nil || ans.IP != "203.0.113.31" || ans.Source != "SSH Tunnel End" {
		t.Fatalf("%+v %v", ans, err)
	}
	if c, ok := WindowsTunnelCommand(l.URL, 6); !ok || c != `cmd /c "curl.exe -fsS -6 -m 10 https://api.ipify.org/"` {
		t.Fatalf("command %q %v", c, ok)
	}
	// URLs with characters cmd interprets are never put on its command line.
	for _, bad := range []string{"https://x/?a=1&b=2", "https://x/%PATH%", `https://x/"`, "https://x/|calc", "https://x/^", "ftp://x/", "https://x/ a"} {
		if _, ok := WindowsTunnelCommand(bad, 4); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	// Unsafe URL on a Windows server: the server's address stands in.
	l.URL = "https://x/?a=1&b=2"
	if ans, err = Lookup(context.Background(), l, tun); err != nil || ans.IP != "198.51.100.5" {
		t.Fatalf("fallback %+v %v", ans, err)
	}
}

type memStore struct {
	st       models.DDNSSettings
	lookups  []models.DDNSLookup
	updaters []models.DDNSUpdater
	history  []models.DDNSIPChange
}

func (m *memStore) DDNSSettings() (models.DDNSSettings, error)      { return m.st, nil }
func (m *memStore) ListDDNSLookups() ([]models.DDNSLookup, error)   { return m.lookups, nil }
func (m *memStore) ListDDNSUpdaters() ([]models.DDNSUpdater, error) { return m.updaters, nil }
func (m *memStore) PruneDDNSIPHistory(time.Time) error              { return nil }
func (m *memStore) AddDDNSIPChange(c models.DDNSIPChange) error {
	m.history = append(m.history, c)
	return nil
}
func (m *memStore) GetDNSProviderConfig(id int64) (*models.DNSProviderConfig, error) {
	if id != 7 {
		return nil, errors.New("not found")
	}
	return &models.DNSProviderConfig{ID: 7, Name: "CF", Provider: "cloudflare", Credentials: `{"api_token":"cf-token"}`}, nil
}
func (m *memStore) CurrentDDNSIP(family int) string {
	for i := len(m.history) - 1; i >= 0; i-- {
		if m.history[i].Family == family {
			return m.history[i].New
		}
	}
	return ""
}
func (m *memStore) SetDDNSUpdaterStatus(id, v4, v6, errText string, _ time.Time) error {
	for i := range m.updaters {
		if m.updaters[i].ID == id {
			m.updaters[i].LastErr = errText
			if errText == "" {
				m.updaters[i].LastIPv4, m.updaters[i].LastIPv6 = v4, v6
			}
		}
	}
	return nil
}

func TestEngineCycle(t *testing.T) {
	m := &memStore{
		st: models.DDNSSettings{IntervalSeconds: 300},
		lookups: []models.DDNSLookup{
			{ID: "tun", Name: "SSH Tunnel End", Kind: "tunnel", Family: 4, Enabled: true},
			{ID: "web", Name: "ipify", Kind: "http", Family: 4, Enabled: true},
			{ID: "off", Name: "off", Kind: "http", Family: 4},
		},
		updaters: []models.DDNSUpdater{{ID: "u1", Name: "CF", Enabled: true, Method: "libdns", DNSProviderID: 7, Zone: "example.com",
			Records: []models.DDNSRecord{{Name: "home.example.com", Type: "A"}}}},
	}
	tun := &fakeTunnel{}
	e := New(m, tun)
	answers := map[string]string{"tun": "203.0.113.1", "web": "203.0.113.2"}
	var asked []string
	e.lookup = func(_ context.Context, l models.DDNSLookup, _ Tunnel) (Answer, error) {
		asked = append(asked, l.ID)
		return Answer{IP: answers[l.ID], Source: l.Name}, nil
	}
	var sent []Target
	var creds map[string]string
	e.update = func(_ context.Context, method, provider string, c map[string]string, tg Target) error {
		if method != "libdns" || provider != "cloudflare" {
			t.Errorf("method %s provider %s", method, provider)
		}
		creds = c
		sent = append(sent, tg)
		return nil
	}
	var changes []models.DDNSIPChange
	e.OnIPChange = func(c models.DDNSIPChange, _ []UpdateResult) { changes = append(changes, c) }

	// Tunnel off: the tunnel lookup is skipped.
	res := e.Cycle(context.Background(), false, "")
	if len(res) != 1 || res[0].Error != "" || sent[0].IPv4 != "203.0.113.2" || creds["api_token"] != "cf-token" || strings.Join(asked, ",") != "web" {
		t.Fatalf("res %+v sent %+v asked %v", res, sent, asked)
	}
	// Same IP: nothing sent.
	if res = e.Cycle(context.Background(), false, ""); len(res) != 0 {
		t.Fatalf("unchanged IP sent again: %+v", res)
	}
	// Tunnel on: its server is asked first and its address wins.
	tun.on, asked = true, nil
	res = e.Cycle(context.Background(), false, "")
	if len(res) != 1 || sent[len(sent)-1].IPv4 != "203.0.113.1" || asked[0] != "tun" || len(changes) != 2 {
		t.Fatalf("tunnel: res %+v asked %v changes %+v", res, asked, changes)
	}
	// Cross-Check: the two lookups disagree, so nothing is updated.
	m.st.CrossCheck = true
	answers["tun"] = "203.0.113.9"
	if res = e.Cycle(context.Background(), false, ""); len(res) != 0 {
		t.Fatalf("disagreeing lookups updated: %+v", res)
	}
	// Failures back off.
	m.st.CrossCheck = false
	e.update = func(context.Context, string, string, map[string]string, Target) error { return errors.New("boom") }
	if res = e.Cycle(context.Background(), false, ""); len(res) != 1 || res[0].Error != "boom" {
		t.Fatalf("failure %+v", res)
	}
	if res = e.Cycle(context.Background(), false, ""); len(res) != 0 {
		t.Fatalf("retried before the backoff: %+v", res)
	}
	// Update Now ignores the backoff.
	if res = e.Cycle(context.Background(), true, "u1"); len(res) != 1 {
		t.Fatalf("forced %+v", res)
	}
}

func TestDynDNS2AndCustomHTTP(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.RequestURI())
		if r.URL.Path == "/nic/update" {
			if u, p, _ := r.BasicAuth(); u != "me" || p != "pw" {
				_, _ = io.WriteString(w, "badauth")
				return
			}
			_, _ = io.WriteString(w, "good 203.0.113.5\nnochg 203.0.113.5")
		}
	}))
	defer srv.Close()
	tg := Target{IPv4: "203.0.113.5", IPv6: "2001:db8::5", Records: []models.DDNSRecord{{Name: "b.example.net", Type: "A"}, {Name: "a.example.net", Type: "AAAA"}}}
	if err := Update(context.Background(), "dyndns2", "", map[string]string{"server": srv.URL, "username": "me", "password": "pw"}, tg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got[0], "hostname=a.example.net%2Cb.example.net") || !strings.Contains(got[0], "myip=203.0.113.5") || !strings.Contains(got[0], "myipv6=2001%3Adb8%3A%3A5") {
		t.Fatalf("request %v", got)
	}
	if err := Update(context.Background(), "dyndns2", "", map[string]string{"server": srv.URL, "username": "me", "password": "x"}, tg); err == nil || !strings.Contains(err.Error(), "badauth") {
		t.Fatalf("badauth: %v", err)
	}
	got = nil
	if err := Update(context.Background(), "http", "", map[string]string{"url": srv.URL + "/set?h={hostname}&ip={ip}", "method": "GET"}, tg); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !strings.Contains(got[0], "h=b.example.net&ip=203.0.113.5") || !strings.Contains(got[1], "ip=2001%3Adb8%3A%3A5") {
		t.Fatalf("custom %v", got)
	}
}

func TestValidateUpdater(t *testing.T) {
	cert := func(id int64) (string, bool) {
		return map[int64]string{7: "cloudflare", 8: "azure"}[id], id == 7 || id == 8
	}
	u := models.DDNSUpdater{Name: "CF", Method: "libdns", DNSProviderID: 7, Zone: "Example.com.", Config: map[string]string{"x": "y"},
		Records: []models.DDNSRecord{{Name: "Home.example.com.", Type: "A"}, {Name: "home.example.com", Type: "A"}}}
	if err := ValidateUpdater(&u, cert); err != nil || u.Zone != "example.com" || len(u.Records) != 1 || u.TTL != 300 || len(u.Config) != 0 {
		t.Fatalf("%v %+v", err, u)
	}
	for _, bad := range []models.DDNSUpdater{
		{Name: "x", Method: "libdns", DNSProviderID: 8, Zone: "example.com", Records: u.Records},                                               // no libdns for azure
		{Name: "x", Method: "libdns", DNSProviderID: 7, Zone: "example.org", Records: u.Records},                                               // record outside the zone
		{Name: "x", Method: "libdns", Provider: "porkbun", Zone: "example.com", Config: map[string]string{"api_key": "k"}, Records: u.Records}, // missing secret
		{Name: "x", Method: "dyndns2", Config: map[string]string{"username": "u", "password": "p"}},                                            // no records
		{Name: "x", Method: "http", Config: map[string]string{"url": "ftp://x"}, Records: u.Records},
	} {
		if err := ValidateUpdater(&bad, cert); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	s := models.DDNSUpdater{Name: "PB", Method: "libdns", Provider: "porkbun", Zone: "example.com", Config: map[string]string{"api_key": "k", "api_secret_key": "s"}, Records: u.Records}
	if err := ValidateUpdater(&s, cert); err != nil {
		t.Fatal(err)
	}
	if _, err := newLibdns("porkbun", s.Config); err != nil {
		t.Fatal(err)
	}
	if p, err := newLibdns("digitalocean", map[string]string{"api_token": "t"}); err != nil || !strings.Contains(fmtJSON(p), `"auth_token":"t"`) {
		t.Fatalf("digitalocean credentials %v %v", fmtJSON(p), err)
	}
}

func fmtJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
