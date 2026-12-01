package models

import (
	"regexp"
	"strings"
	"testing"
)

func TestDNSProviderCatalogue(t *testing.T) {
	idRe := regexp.MustCompile(`^[a-z0-9]+$`)
	keyRe := regexp.MustCompile(`^[a-z0-9_]+$`)
	seen := map[string]bool{}
	for _, p := range DNSProviders {
		if !idRe.MatchString(p.ID) || seen[p.ID] {
			t.Errorf("bad or duplicate provider id %q", p.ID)
		}
		seen[p.ID] = true
		if !strings.HasPrefix(p.Module, "github.com/caddy-dns/"+p.ID) {
			t.Errorf("%s: module %q does not match the id", p.ID, p.Module)
		}
		if p.Name == "" || len(p.Fields) == 0 {
			t.Errorf("%s: needs a name and at least one field", p.ID)
		}
		required := 0
		for _, f := range p.Fields {
			if !keyRe.MatchString(f.Key) || f.Label == "" {
				t.Errorf("%s: bad field %+v", p.ID, f)
			}
			if !f.Optional {
				required++
			}
		}
		if required == 0 {
			t.Errorf("%s: every field is optional", p.ID)
		}
	}
	if len(DNSProviders) < 30 {
		t.Errorf("catalogue has %d providers, want at least 30", len(DNSProviders))
	}
}

func TestDNSProviderLookup(t *testing.T) {
	if got := DNSProviderModule("Hetzner"); got != "github.com/caddy-dns/hetzner/v2" {
		t.Errorf("hetzner module = %q", got)
	}
	if got := DNSProviderModule("somethingnew"); got != "github.com/caddy-dns/somethingnew" {
		t.Errorf("unknown module = %q", got)
	}
	if !DNSFieldAllowed("route53", "region") || DNSFieldAllowed("route53", "api_token") {
		t.Error("route53 field check is wrong")
	}
	if !DNSFieldAllowed("custombuild", "anything") {
		t.Error("unknown providers should accept any key")
	}
}
