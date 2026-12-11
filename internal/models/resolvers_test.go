package models

import (
	"slices"
	"testing"
)

func TestNormalizeResolvers(t *testing.T) {
	got, err := NormalizeResolvers([]string{"1.1.1.1  8.8.8.8:5353", "", "1.1.1.1,[2606:4700:4700::1111]:53", "2001:4860:4860::8888"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.1.1.1", "8.8.8.8:5353", "[2606:4700:4700::1111]:53", "2001:4860:4860::8888"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got, err := NormalizeResolvers(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty: %q %v", got, err)
	}
	for _, bad := range []string{"dns.google", "1.1.1.1:0", "1.1.1.1:99999", "fe80::1%eth0", "1.1.1.1;rm", "1.1.1.1}"} {
		if _, err := NormalizeResolvers([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := NormalizeResolvers([]string{"1.0.0.1 1.0.0.2 1.0.0.3 1.0.0.4 1.0.0.5 1.0.0.6 1.0.0.7 1.0.0.8 1.0.0.9"}); err == nil {
		t.Error("more than MaxResolvers accepted")
	}
}
