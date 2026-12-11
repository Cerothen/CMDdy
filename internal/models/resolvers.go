package models

import (
	"fmt"
	"net/netip"
	"strings"
)

// MaxResolvers caps how many TLS DNS resolvers can be set.
const MaxResolvers = 8

// NormalizeResolvers checks TLS DNS resolvers: each an IP address with an optional port
// ("1.1.1.1", "1.1.1.1:53", "[2606:4700::1111]:53"). Blanks and repeats are dropped.
func NormalizeResolvers(in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range in {
		for _, s := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
			var norm string
			if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 && ap.Addr().Zone() == "" {
				norm = ap.String()
			} else if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
				norm = a.String()
			} else {
				return nil, fmt.Errorf("DNS resolver %q is not an IP address (with an optional :port)", s)
			}
			if !seen[norm] {
				seen[norm] = true
				out = append(out, norm)
			}
		}
	}
	if len(out) > MaxResolvers {
		return nil, fmt.Errorf("at most %d DNS resolvers", MaxResolvers)
	}
	return out, nil
}
