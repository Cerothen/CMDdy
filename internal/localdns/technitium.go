package localdns

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Technitium DNS Server: zone records through /api/zones/records/*, API token.
func init() {
	register(&Provider{Key: "technitium", Label: "Technitium DNS", URLExample: "http://192.168.1.4:5380", Wildcards: true,
		Info: "Adds A/AAAA records to an authoritative zone. Create an API token under Administration > Sessions.",
		Fields: []Field{
			{Key: "token", Label: "API Token", Type: "password", Required: true},
			{Key: "zone", Label: "Zone", Type: "text", Placeholder: "home.lan", Info: "The zone records go into. Blank: the closest zone the server is authoritative for."},
			{Key: "create_zone", Label: "Create Zone per Host", Type: "select", Default: "yes", Options: [][2]string{{"yes", "Yes"}, {"no", "No"}},
				Info: "When no zone holds a hostname, create a primary zone named exactly after it, so the rest of its domain still resolves normally. CMDdy deletes that zone again once it holds no CMDdy records."},
			skipTLSField,
		},
		newClient: func(base string, cfg map[string]string, hc *http.Client) Client {
			return &technitium{base: base + "/api/zones", hc: hc, token: cfg["token"], zone: strings.TrimSuffix(strings.TrimSpace(cfg["zone"]), "."), create: cfg["create_zone"] != "no"}
		}})
}

type technitium struct {
	base   string
	hc     *http.Client
	token  string
	zone   string
	create bool
}

// zonePrefix marks a record whose zone CMDdy created (its ID).
const zonePrefix = "zone:"

type tdnsAnswer struct {
	Status       string `json:"status"`
	ErrorMessage string `json:"errorMessage"`
	Response     struct {
		Zone struct {
			Name string `json:"name"`
		} `json:"zone"`
		Records []struct {
			Name  string `json:"name"`
			Type  string `json:"type"`
			RData struct {
				IPAddress string `json:"ipAddress"`
			} `json:"rData"`
		} `json:"records"`
	} `json:"response"`
}

func (t *technitium) do(ctx context.Context, action string, v url.Values) (tdnsAnswer, error) {
	var a tdnsAnswer
	v.Set("token", t.token)
	if err := call(ctx, t.hc, http.MethodPost, t.base+"/"+action, nil, v, &a); err != nil {
		return a, err
	}
	if a.Status != "ok" {
		if a.ErrorMessage == "" {
			a.ErrorMessage = a.Status
		}
		return a, fmt.Errorf("Technitium: %s", a.ErrorMessage)
	}
	return a, nil
}

func (t *technitium) withZone(v url.Values) url.Values {
	if t.zone != "" {
		v.Set("zone", t.zone)
	}
	return v
}

// List looks up each host: a server can hold many zones, so there is no cheap full list.
func (t *technitium) List(ctx context.Context, hosts []string) ([]Record, error) {
	out := []Record{}
	for _, h := range hosts {
		a, err := t.do(ctx, "records/get", t.withZone(url.Values{"domain": {h}}))
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "zone") {
				continue // no zone holds this name: nothing there
			}
			return nil, err
		}
		for _, r := range a.Response.Records {
			if strings.EqualFold(strings.TrimSuffix(r.Name, "."), h) && (r.Type == "A" || r.Type == "AAAA") && r.RData.IPAddress != "" {
				out = append(out, Record{Host: h, Type: r.Type, Value: r.RData.IPAddress})
			}
		}
	}
	return out, nil
}

func (t *technitium) addRecord(ctx context.Context, rec Record, zone string) error {
	v := url.Values{"domain": {rec.Host}, "type": {rec.Type}, "ipAddress": {rec.Value}, "ttl": {"300"}, "comments": {Marker}}
	if zone != "" {
		v.Set("zone", zone)
	}
	_, err := t.do(ctx, "records/add", v)
	return err
}

func (t *technitium) Add(ctx context.Context, rec Record) (string, error) {
	err := t.addRecord(ctx, rec, t.zone)
	if err == nil || t.zone != "" || !t.create || !strings.Contains(strings.ToLower(err.Error()), "zone") {
		return "", err
	}
	if isWildcard(rec.Host) {
		// A zone made for it would also answer for the domain's own records (mail...).
		return "", fmt.Errorf("Technitium has no zone for %s: add one for %s first", rec.Host, rec.Host[2:])
	}
	// No zone holds the name: a zone of its own keeps the parent domain resolving upstream.
	if _, zerr := t.do(ctx, "create", url.Values{"zone": {rec.Host}, "type": {"Primary"}}); zerr != nil && !strings.Contains(strings.ToLower(zerr.Error()), "already exists") {
		return "", zerr
	}
	if err := t.addRecord(ctx, rec, rec.Host); err != nil {
		return "", err
	}
	return zonePrefix + rec.Host, nil
}

func (t *technitium) Delete(ctx context.Context, rec Record) error {
	zone := t.zone
	if strings.HasPrefix(rec.ID, zonePrefix) {
		zone = strings.TrimPrefix(rec.ID, zonePrefix)
	}
	v := url.Values{"domain": {rec.Host}, "type": {rec.Type}, "ipAddress": {rec.Value}}
	if zone != "" {
		v.Set("zone", zone)
	}
	if _, err := t.do(ctx, "records/delete", v); err != nil && !strings.Contains(strings.ToLower(err.Error()), "not found") {
		return err
	}
	if !strings.HasPrefix(rec.ID, zonePrefix) {
		return nil
	}
	// A zone CMDdy created goes once only its SOA and NS records are left.
	a, err := t.do(ctx, "records/get", url.Values{"domain": {zone}, "zone": {zone}, "listZone": {"true"}})
	if err != nil {
		return err // the ledger row stays, so the next sync checks the zone again
	}
	for _, r := range a.Response.Records {
		if r.Type != "SOA" && r.Type != "NS" {
			return nil
		}
	}
	_, err = t.do(ctx, "delete", url.Values{"zone": {zone}})
	return err
}

func (t *technitium) Apply(context.Context) error { return nil }
func (t *technitium) Close(context.Context)       {}
