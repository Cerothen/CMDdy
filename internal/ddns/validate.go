package ddns

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

func httpURL(s string) bool {
	u, err := url.Parse(strings.TrimSpace(s))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// ValidateLookup checks an IP lookup and fills in defaults.
func ValidateLookup(l *models.DDNSLookup) error {
	l.Name, l.URL, l.Pattern = strings.TrimSpace(l.Name), strings.TrimSpace(l.URL), strings.TrimSpace(l.Pattern)
	if l.Kind == "" {
		l.Kind = models.DDNSLookupHTTP
	}
	if l.Method == "" {
		l.Method = http.MethodGet
	}
	if l.Extract == "" {
		l.Extract = models.DDNSExtractAuto
	}
	if l.Timeout == 0 {
		l.Timeout = 10
	}
	clean := map[string]string{}
	for k, v := range l.Headers {
		if k = strings.TrimSpace(k); k != "" {
			clean[k] = v
		}
	}
	l.Headers = clean
	switch {
	case l.Name == "" || len(l.Name) > 100:
		return fmt.Errorf("name is required (at most 100 characters)")
	case l.Kind != models.DDNSLookupHTTP && l.Kind != models.DDNSLookupTunnel:
		return fmt.Errorf("unknown lookup kind %q", l.Kind)
	case l.Family != 4 && l.Family != 6:
		return fmt.Errorf("IP version must be 4 or 6")
	case !httpURL(l.URL):
		return fmt.Errorf("URL must be an http:// or https:// address")
	case l.Method != http.MethodGet && l.Method != http.MethodPost:
		return fmt.Errorf("method must be GET or POST")
	case l.Extract != models.DDNSExtractAuto && l.Extract != models.DDNSExtractRegex && l.Extract != models.DDNSExtractJSON:
		return fmt.Errorf("unknown way to read the IP %q", l.Extract)
	case l.Extract != models.DDNSExtractAuto && l.Pattern == "":
		return fmt.Errorf("enter the regex or JSON path that finds the IP")
	case l.Timeout < 1 || l.Timeout > 60:
		return fmt.Errorf("timeout must be 1 to 60 seconds")
	}
	if l.Extract == models.DDNSExtractRegex {
		if _, err := regexp.Compile(l.Pattern); err != nil {
			return fmt.Errorf("regex: %v", err)
		}
	}
	if l.Kind == models.DDNSLookupTunnel && l.Method != http.MethodGet {
		return fmt.Errorf("tunnel lookups only use GET")
	}
	return nil
}

var recordRe = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateUpdater checks an updater and keeps only its method's settings. provider
// returns the DNS-01 provider ID of a Certificates entry (false = no such entry).
func ValidateUpdater(u *models.DDNSUpdater, provider func(id int64) (string, bool)) error {
	u.Name, u.Zone = strings.TrimSpace(u.Name), strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Zone)), ".")
	if u.Name == "" || len(u.Name) > 100 {
		return fmt.Errorf("name is required (at most 100 characters)")
	}
	if u.TTL == 0 {
		u.TTL = 300
	}
	if u.TTL < 60 || u.TTL > 86400 {
		return fmt.Errorf("TTL must be 60 to 86400 seconds")
	}
	var fields []models.DNSField
	switch u.Method {
	case models.DDNSMethodLibdns:
		if u.DNSProviderID != 0 {
			id, ok := provider(u.DNSProviderID)
			if !ok {
				return fmt.Errorf("the DNS provider picked under Certificates does not exist")
			}
			if !HasLibdns(id) {
				return fmt.Errorf("that DNS provider can't be used for dynamic DNS")
			}
			u.Provider, u.Config = "", map[string]string{}
			break
		}
		if !HasLibdns(u.Provider) {
			return fmt.Errorf("pick a DNS host")
		}
		for _, p := range LibdnsProviders() {
			if p.ID == u.Provider {
				fields = p.Fields
			}
		}
		if u.Zone == "" {
			return fmt.Errorf("zone is required, e.g. example.com")
		}
	case models.DDNSMethodDynDNS2, models.DDNSMethodHTTP:
		u.DNSProviderID, u.Provider = 0, ""
		fields = MethodFields[u.Method]
	default:
		return fmt.Errorf("unknown update method %q", u.Method)
	}
	if u.Method == models.DDNSMethodLibdns && u.DNSProviderID != 0 && u.Zone == "" {
		return fmt.Errorf("zone is required, e.g. example.com")
	}
	if fields != nil {
		clean := map[string]string{}
		for _, f := range fields {
			v := u.Config[f.Key]
			if !f.Secret {
				v = strings.TrimSpace(v)
			}
			if v == "" && !f.Optional {
				return fmt.Errorf("%s is required", f.Label)
			}
			clean[f.Key] = v
		}
		u.Config = clean
	}
	switch u.Method {
	case models.DDNSMethodDynDNS2:
		if s := u.Config["server"]; s != "" && !httpURL(s) {
			return fmt.Errorf("server URL must be an http:// or https:// address")
		}
	case models.DDNSMethodHTTP:
		if !httpURL(strings.NewReplacer("{ip}", "0", "{ip4}", "0", "{ip6}", "0", "{hostname}", "h", "{type}", "A").Replace(u.Config["url"])) {
			return fmt.Errorf("URL must be an http:// or https:// address")
		}
		m := strings.ToUpper(u.Config["method"])
		if m == "" {
			m = http.MethodGet
		}
		if m != http.MethodGet && m != http.MethodPost && m != http.MethodPut {
			return fmt.Errorf("method must be GET, POST or PUT")
		}
		u.Config["method"] = m
	}
	if len(u.Records) == 0 {
		return fmt.Errorf("add at least one record")
	}
	seen := map[string]bool{}
	recs := u.Records[:0]
	for _, r := range u.Records {
		r.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Name)), ".")
		if r.Type != "A" && r.Type != "AAAA" {
			return fmt.Errorf("%s: type must be A or AAAA", r.Name)
		}
		if !recordRe.MatchString(r.Name) {
			return fmt.Errorf("%q is not a full host name", r.Name)
		}
		if u.Method == models.DDNSMethodLibdns && r.Name != u.Zone && !strings.HasSuffix(r.Name, "."+u.Zone) {
			return fmt.Errorf("%s is not in the zone %s", r.Name, u.Zone)
		}
		if k := r.Name + "/" + r.Type; !seen[k] {
			seen[k] = true
			recs = append(recs, r)
		}
	}
	u.Records = recs
	return nil
}
