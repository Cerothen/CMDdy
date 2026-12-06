package handlers

import "testing"

func TestValidTrustedProxies(t *testing.T) {
	got, err := validTrustedProxies("203.0.113.0/24, private_ranges\n198.51.100.7")
	if err != nil || got != "private_ranges\n203.0.113.0/24\n198.51.100.7" {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := validTrustedProxies(""); err != nil || got != "" {
		t.Errorf("empty: %q, %v", got, err)
	}
	for _, bad := range []string{"example.com", "10.0.0.0/99", "1.2.3.4}"} {
		if _, err := validTrustedProxies(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}
