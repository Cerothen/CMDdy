package handlers

import "testing"

func TestValidNeverBanList(t *testing.T) {
	got, err := validNeverBanList("203.0.113.4, home.example.org\n198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if want := "203.0.113.4\nhome.example.org\n198.51.100.0/24"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, bad := range []string{"not a host", "bad_name.example", "203.0.113.0/33", "1.2.3"} {
		if _, err := validNeverBanList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
