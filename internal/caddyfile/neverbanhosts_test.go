package caddyfile

import (
	"context"
	"net/netip"
	"reflect"
	"testing"

	"github.com/Cerothen/CMDdy/internal/threat"
)

func TestWhitelistTokensResolvesHostnames(t *testing.T) {
	old := threat.Hostnames
	defer func() { threat.Hostnames = old }()
	threat.Hostnames = threat.NewHostResolver(func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
	}, nil)
	got := whitelistTokens(true, "home.example.org\n203.0.113.0/24", "198.51.100.9")
	want := []string{"private_ranges", "198.51.100.9", "203.0.113.0/24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("whitelistTokens = %v, want %v", got, want)
	}
}
