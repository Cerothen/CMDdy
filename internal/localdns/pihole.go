package localdns

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Pi-hole v6: Local DNS records (config dns.hosts), session from POST /api/auth.
func init() {
	register(&Provider{Key: "pihole", Label: "Pi-hole (v6)", URLExample: "http://192.168.1.3",
		Info: "Uses Local DNS records (Settings > Local DNS Records). Pi-hole v6 or newer. Use an app password (Settings > Web interface / API) or the web password.",
		Fields: []Field{
			{Key: "password", Label: "App Password", Type: "password", Info: "Leave blank if the Pi-hole has no password."},
			skipTLSField,
		},
		newClient: func(base string, cfg map[string]string, hc *http.Client) Client {
			return &pihole{base: base, hc: hc, password: cfg["password"]}
		}})
}

type pihole struct {
	base     string
	hc       *http.Client
	password string

	mu  sync.Mutex
	sid string
}

func (p *pihole) session(ctx context.Context) (http.Header, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sid != "" {
		return http.Header{"X-Ftl-Sid": {p.sid}}, nil
	}
	var r struct {
		Session struct {
			Valid   bool   `json:"valid"`
			SID     string `json:"sid"`
			Message string `json:"message"`
		} `json:"session"`
	}
	if err := call(ctx, p.hc, http.MethodPost, p.base+"/api/auth", nil, map[string]string{"password": p.password}, &r); err != nil {
		if isStatus(err, http.StatusUnauthorized) {
			return nil, fmt.Errorf("Pi-hole refused the password")
		}
		return nil, err
	}
	if !r.Session.Valid {
		return nil, fmt.Errorf("Pi-hole sign-in failed: %s", r.Session.Message)
	}
	p.sid = r.Session.SID
	if p.sid == "" {
		return http.Header{}, nil // no password set on the Pi-hole
	}
	return http.Header{"X-Ftl-Sid": {p.sid}}, nil
}

func (p *pihole) List(ctx context.Context, _ []string) ([]Record, error) {
	h, err := p.session(ctx)
	if err != nil {
		return nil, err
	}
	var r struct {
		Config struct {
			DNS struct {
				Hosts []string `json:"hosts"`
			} `json:"dns"`
		} `json:"config"`
	}
	if err := call(ctx, p.hc, http.MethodGet, p.base+"/api/config/dns/hosts", h, nil, &r); err != nil {
		return nil, err
	}
	out := []Record{}
	for _, e := range r.Config.DNS.Hosts {
		f := strings.Fields(e)
		if len(f) < 2 || RecordType(f[0]) == "" {
			continue
		}
		for _, host := range f[1:] {
			out = append(out, Record{Host: strings.ToLower(host), Type: RecordType(f[0]), Value: f[0], ID: e})
		}
	}
	return out, nil
}

func entry(rec Record) string { return rec.Value + " " + rec.Host }

func (p *pihole) Add(ctx context.Context, rec Record) (string, error) {
	h, err := p.session(ctx)
	if err != nil {
		return "", err
	}
	e := entry(rec)
	return e, call(ctx, p.hc, http.MethodPut, p.base+"/api/config/dns/hosts/"+url.PathEscape(e), h, nil, nil)
}

func (p *pihole) Delete(ctx context.Context, rec Record) error {
	h, err := p.session(ctx)
	if err != nil {
		return err
	}
	e := rec.ID
	if e == "" {
		e = entry(rec)
	}
	err = call(ctx, p.hc, http.MethodDelete, p.base+"/api/config/dns/hosts/"+url.PathEscape(e), h, nil, nil)
	if isStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

func (p *pihole) Apply(context.Context) error { return nil }

// Close signs out, so the Pi-hole doesn't run out of API seats.
func (p *pihole) Close(ctx context.Context) {
	p.mu.Lock()
	sid := p.sid
	p.sid = ""
	p.mu.Unlock()
	if sid == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = call(ctx, p.hc, http.MethodDelete, p.base+"/api/auth", http.Header{"X-Ftl-Sid": {sid}}, nil, nil)
}
