package localdns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OPNsense: Unbound host overrides and Dnsmasq hosts, API key + secret (basic auth).
// Both need a reconfigure after changes.
func init() {
	fields := []Field{
		{Key: "key", Label: "API Key", Type: "text", Required: true, Info: "System > Access > Users: edit a user and create an API key. The user needs the privileges for this DNS service."},
		{Key: "secret", Label: "API Secret", Type: "password", Required: true},
		skipTLSField,
	}
	register(&Provider{Key: "opnsense_unbound", Label: "OPNsense Unbound", URLExample: "https://192.168.1.1", needsDomain: true, Wildcards: true, wildcardAlone: true,
		Info: "Uses Unbound DNS host overrides (Services > Unbound DNS > Overrides).", Fields: fields,
		newClient: func(base string, cfg map[string]string, hc *http.Client) Client {
			return &opnsense{base: base + "/api/unbound", hc: hc, hdr: basicAuth(cfg["key"], cfg["secret"]), unbound: true}
		}})
	register(&Provider{Key: "opnsense_dnsmasq", Label: "OPNsense Dnsmasq", URLExample: "https://192.168.1.1", needsDomain: true, Wildcards: true,
		Info: "Uses Dnsmasq DNS hosts (Services > Dnsmasq DNS & DHCP > Hosts). OPNsense 25.1 or newer.", Fields: fields,
		newClient: func(base string, cfg map[string]string, hc *http.Client) Client {
			return &opnsense{base: base + "/api/dnsmasq", hc: hc, hdr: basicAuth(cfg["key"], cfg["secret"])}
		}})
}

type opnsense struct {
	base    string
	hc      *http.Client
	hdr     http.Header
	unbound bool
	wild    []Record // wildcards added since the last Apply
}

// unboundPoll is how often Unbound is asked whether it runs after a wildcard was added.
var unboundPoll = time.Second

func (o *opnsense) running(ctx context.Context) (bool, error) {
	var r struct {
		Status string `json:"status"`
	}
	err := call(ctx, o.hc, http.MethodGet, o.base+"/service/status", o.hdr, nil, &r)
	return r.Status == "running", err
}

func (o *opnsense) path(action string) string {
	if o.unbound {
		return o.base + "/settings/" + action + "HostOverride"
	}
	return o.base + "/settings/" + action + "Host"
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }

// Names returns the name and id of every override and alias, whatever its type. It is
// asked before a wildcard is added, so it also makes sure Apply can tell if Unbound stops.
func (o *opnsense) Names(ctx context.Context) ([]Record, error) {
	if ok, err := o.running(ctx); err != nil {
		return nil, fmt.Errorf("OPNsense does not say whether Unbound is running, which wildcards need: %w", err)
	} else if !ok {
		return nil, errors.New("Unbound is not running on OPNsense, so wildcards can't be checked")
	}
	out := []Record{}
	for _, p := range []string{o.path("search"), o.base + "/settings/searchHostAlias"} {
		var r struct {
			Rows []map[string]any `json:"rows"`
		}
		if err := call(ctx, o.hc, http.MethodPost, p, o.hdr, map[string]any{"current": 1, "rowCount": -1, "searchPhrase": ""}, &r); err != nil {
			return nil, err
		}
		for _, row := range r.Rows {
			if name := strings.ToLower(strings.Trim(str(row, "hostname")+"."+str(row, "domain"), ".")); name != "" {
				out = append(out, Record{Host: name, ID: str(row, "uuid")})
			}
		}
	}
	return out, nil
}

func (o *opnsense) List(ctx context.Context, _ []string) ([]Record, error) {
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := call(ctx, o.hc, http.MethodPost, o.path("search"), o.hdr, map[string]any{"current": 1, "rowCount": -1, "searchPhrase": ""}, &r); err != nil {
		return nil, err
	}
	out := []Record{}
	for _, row := range r.Rows {
		hostKey, valKey := "host", "ip"
		if o.unbound {
			hostKey, valKey = "hostname", "server"
			// The grid shows option labels ("A (IPv4 address)"): only A and AAAA rows count.
			if rr := strings.Fields(str(row, "rr")); len(rr) == 0 || (rr[0] != "A" && rr[0] != "AAAA") {
				continue
			}
		}
		name := strings.ToLower(str(row, hostKey))
		if d := strings.ToLower(str(row, "domain")); d != "" {
			name += "." + d
		}
		for _, v := range strings.Split(str(row, valKey), ",") {
			if v = strings.TrimSpace(v); RecordType(v) != "" {
				out = append(out, Record{Host: name, Type: RecordType(v), Value: v, ID: str(row, "uuid")})
			}
		}
	}
	return out, nil
}

func (o *opnsense) Add(ctx context.Context, rec Record) (string, error) {
	host, domain := splitFQDN(rec.Host)
	if domain == "" {
		return "", fmt.Errorf("%s has no domain part, which OPNsense needs", rec.Host)
	}
	item := map[string]string{"enabled": "1", "hostname": host, "domain": domain, "rr": rec.Type, "server": rec.Value, "description": Marker}
	key := "host"
	if !o.unbound {
		item = map[string]string{"host": host, "domain": domain, "ip": rec.Value, "descr": Marker}
	}
	var r struct {
		Result      string         `json:"result"`
		UUID        string         `json:"uuid"`
		Validations map[string]any `json:"validations"`
	}
	if err := call(ctx, o.hc, http.MethodPost, o.path("add"), o.hdr, map[string]any{key: item}, &r); err != nil {
		return "", err
	}
	if r.Result != "saved" || r.UUID == "" {
		return "", fmt.Errorf("OPNsense did not save %s: %v", rec.Host, r.Validations)
	}
	if o.unbound && isWildcard(rec.Host) {
		rec.ID = r.UUID
		o.wild = append(o.wild, rec)
	}
	return r.UUID, nil
}

func (o *opnsense) Delete(ctx context.Context, rec Record) error {
	if rec.ID == "" {
		return fmt.Errorf("no OPNsense id for %s", rec.Host)
	}
	var r struct {
		Result string `json:"result"`
	}
	if err := call(ctx, o.hc, http.MethodPost, o.path("del")+"/"+url.PathEscape(rec.ID), o.hdr, map[string]any{}, &r); err != nil {
		return err
	}
	if r.Result != "deleted" && r.Result != "not found" {
		return fmt.Errorf("OPNsense did not delete %s: %s", rec.Host, r.Result)
	}
	return nil
}

// Apply makes the changes live. Unbound does not start when a name under a wildcard has a
// record of its own, and OPNsense adds some that its API doesn't list (its own hostname
// in the system domain, static DHCP names): new wildcards are then taken out again.
func (o *opnsense) Apply(ctx context.Context) error {
	wild := o.wild
	o.wild = nil
	if err := o.reconfigure(ctx); err != nil && len(wild) == 0 {
		return err
	}
	if len(wild) == 0 {
		return nil
	}
	for range 8 {
		select {
		case <-ctx.Done():
		case <-time.After(unboundPoll):
		}
		if ok, _ := o.running(ctx); ok {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	we := &wildcardError{}
	var errs []error
	for _, rec := range wild {
		we.hosts = append(we.hosts, rec.Host)
		errs = append(errs, o.Delete(ctx, rec))
	}
	we.err = errors.Join(append(errs, o.reconfigure(ctx))...)
	return we
}

func (o *opnsense) reconfigure(ctx context.Context) error {
	var r struct {
		Status string `json:"status"`
	}
	if err := call(ctx, o.hc, http.MethodPost, o.base+"/service/reconfigure", o.hdr, map[string]any{}, &r); err != nil {
		return err
	}
	if s := strings.ToLower(strings.TrimSpace(r.Status)); s != "ok" && s != "" {
		return fmt.Errorf("OPNsense reconfigure: %s", r.Status)
	}
	return nil
}

func (o *opnsense) Close(context.Context) {}
