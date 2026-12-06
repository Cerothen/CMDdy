package handlers

import "testing"

func TestColourValue(t *testing.T) {
	for _, ok := range []string{"", "#3b82f6", "3b82f6", "#fff", "#3B82F6AA"} {
		if err := colourValue(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"#zzz", "red }", "#3b82f6\nimport x", "#12345"} {
		if colourValue(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
