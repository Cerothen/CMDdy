package threat

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Hostnames in the fail2ban "never ban" list are looked up every HostRefresh. An address a
// hostname no longer resolves to stays on the list for HostGrace after it was last seen.
const (
	HostRefresh       = 10 * time.Minute
	HostGrace         = 6 * time.Hour
	hostLookupTimeout = 5 * time.Second
)

var hostProfile = idna.New(idna.MapForLookup(), idna.VerifyDNSLength(true), idna.BidiRule())

// IsHostname reports whether s is a DNS hostname (not an IP address or CIDR range).
func IsHostname(s string) bool {
	if s == "" || strings.ContainsAny(s, "/: ") || net.ParseIP(s) != nil {
		return false
	}
	a, err := hostProfile.ToASCII(strings.TrimSuffix(s, "."))
	if err != nil || !strings.Contains(a, ".") {
		return false
	}
	tld := a[strings.LastIndex(a, ".")+1:]
	return strings.Trim(tld, "0123456789") != ""
}

// HostResolver caches the addresses of the hostnames in a whitelist.
type HostResolver struct {
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	now    func() time.Time

	mu    sync.Mutex
	names map[string]map[string]time.Time // hostname -> address -> last seen
}

// NewHostResolver creates a resolver; nil lookup and now use the system resolver and clock.
func NewHostResolver(lookup func(ctx context.Context, host string) ([]netip.Addr, error), now func() time.Time) *HostResolver {
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if now == nil {
		now = time.Now
	}
	return &HostResolver{lookup: lookup, now: now, names: map[string]map[string]time.Time{}}
}

// Hostnames resolves the hostnames of the fail2ban whitelist for the ban engine and the Caddyfile.
var Hostnames = NewHostResolver(nil, nil)

func hostKey(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// Expand returns the entries of the lists (one per line, or space / comma separated) with
// each hostname replaced by its cached addresses. A hostname not seen before is looked up now.
func (r *HostResolver) Expand(lists ...string) []string {
	var out []string
	for _, l := range lists {
		for _, v := range models.SplitList(strings.ReplaceAll(l, " ", "\n")) {
			if IsHostname(v) {
				out = append(out, r.addrs(hostKey(v))...)
			} else {
				out = append(out, v)
			}
		}
	}
	return out
}

// Keep forgets the hostnames that are not in the lists.
func (r *HostResolver) Keep(lists ...string) {
	keep := map[string]bool{}
	for _, l := range lists {
		for _, v := range models.SplitList(strings.ReplaceAll(l, " ", "\n")) {
			if IsHostname(v) {
				keep[hostKey(v)] = true
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for n := range r.names {
		if !keep[n] {
			delete(r.names, n)
		}
	}
}

// Refresh looks every hostname up again, drops addresses past their grace period and
// reports whether the addresses in use changed.
func (r *HostResolver) Refresh() bool {
	before := r.signature()
	r.mu.Lock()
	names := make([]string, 0, len(r.names))
	for n := range r.names {
		names = append(names, n)
	}
	r.mu.Unlock()
	for _, n := range names {
		r.resolve(n)
	}
	r.mu.Lock()
	cutoff := r.now().Add(-HostGrace)
	for _, m := range r.names {
		for a, seen := range m {
			if !seen.After(cutoff) {
				delete(m, a)
			}
		}
	}
	r.mu.Unlock()
	return r.signature() != before
}

func (r *HostResolver) addrs(name string) []string {
	r.mu.Lock()
	_, known := r.names[name]
	r.mu.Unlock()
	if !known {
		r.resolve(name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.activeLocked(name)
}

func (r *HostResolver) activeLocked(name string) []string {
	cutoff := r.now().Add(-HostGrace)
	var out []string
	for a, seen := range r.names[name] {
		if seen.After(cutoff) {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

func (r *HostResolver) signature() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var parts []string
	for n := range r.names {
		parts = append(parts, n+"="+strings.Join(r.activeLocked(n), ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// resolve looks name up and marks its addresses as seen now. A failed lookup keeps the
// previous addresses until their grace period runs out.
func (r *HostResolver) resolve(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), hostLookupTimeout)
	addrs, err := r.lookup(ctx, name)
	cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.names[name]
	if m == nil {
		m = map[string]time.Time{}
		r.names[name] = m
	}
	if err != nil {
		return
	}
	now := r.now()
	for _, a := range addrs {
		m[a.Unmap().String()] = now
	}
}
