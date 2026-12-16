package threat

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

type fakeDNS struct {
	answers map[string][]string
	fail    bool
	calls   int
}

func (f *fakeDNS) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	f.calls++
	if f.fail {
		return nil, errors.New("lookup failed")
	}
	var out []netip.Addr
	for _, a := range f.answers[host] {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

func TestIsHostname(t *testing.T) {
	for s, want := range map[string]bool{
		"home.example.org":  true,
		"Home.Example.org.": true,
		"vpn-1.example.com": true,
		"203.0.113.4":       false,
		"203.0.113.0/24":    false,
		"2001:db8::1":       false,
		"1.2.3":             false,
		"localhost":         false,
		"bad_name.example":  false,
		"-x.example.com":    false,
		"":                  false,
	} {
		if got := IsHostname(s); got != want {
			t.Errorf("IsHostname(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestHostResolverGrace(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	dns := &fakeDNS{answers: map[string][]string{"home.example.org": {"198.51.100.1"}}}
	r := NewHostResolver(dns.lookup, func() time.Time { return now })

	got := r.Expand("203.0.113.0/24\nHome.Example.org")
	if want := []string{"203.0.113.0/24", "198.51.100.1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Expand = %v, want %v", got, want)
	}
	r.Expand("home.example.org")
	if dns.calls != 1 {
		t.Fatalf("cached hostname looked up again: %d lookups", dns.calls)
	}

	// The address changes: the old one stays for the grace period.
	dns.answers["home.example.org"] = []string{"198.51.100.2"}
	now = now.Add(HostRefresh)
	if !r.Refresh() {
		t.Fatal("Refresh did not report the new address")
	}
	if got, want := r.Expand("home.example.org"), []string{"198.51.100.1", "198.51.100.2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after change: %v, want %v", got, want)
	}
	if r.Refresh() {
		t.Fatal("Refresh reported a change with the same answer")
	}

	// A failed lookup keeps the addresses.
	dns.fail = true
	now = now.Add(HostRefresh)
	r.Refresh()
	if got := r.Expand("home.example.org"); len(got) != 2 {
		t.Fatalf("failed lookup dropped addresses: %v", got)
	}
	dns.fail = false

	// Six hours after the old address was last seen, it is dropped.
	now = now.Add(HostGrace)
	if !r.Refresh() {
		t.Fatal("Refresh did not report the expired address")
	}
	if got, want := r.Expand("home.example.org"), []string{"198.51.100.2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after grace: %v, want %v", got, want)
	}
}

func TestHostResolverKeep(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]string{"a.example.org": {"192.0.2.1"}, "b.example.org": {"192.0.2.2"}}}
	r := NewHostResolver(dns.lookup, nil)
	r.Expand("a.example.org b.example.org")
	r.Keep("a.example.org\n10.0.0.1")
	if _, ok := r.names["b.example.org"]; ok {
		t.Fatal("removed hostname still tracked")
	}
	if _, ok := r.names["a.example.org"]; !ok {
		t.Fatal("kept hostname forgotten")
	}
}

func TestIgnoredHostname(t *testing.T) {
	old := Hostnames
	defer func() { Hostnames = old }()
	dns := &fakeDNS{answers: map[string][]string{"home.example.org": {"198.51.100.7"}}}
	Hostnames = NewHostResolver(dns.lookup, nil)
	if !Ignored("198.51.100.7", false, "home.example.org") {
		t.Fatal("address of a whitelisted hostname was not ignored")
	}
	if Ignored("198.51.100.8", false, "home.example.org") {
		t.Fatal("other address ignored")
	}
}
