package caddy

import "testing"

func TestNormalizeMemLimit(t *testing.T) {
	for in, want := range map[string]string{"": "", " 512 ": "512MB", "512mb": "512MB", "256MiB": "256MB", "1024 M": "1024MB", "50%": "50%", "100 %": "100%"} {
		got, err := NormalizeMemLimit(in)
		if err != nil || got != want {
			t.Errorf("NormalizeMemLimit(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"0", "0%", "101%", "1.5GB", "abc", "-5", "2GB", "99999999"} {
		if got, err := NormalizeMemLimit(in); err == nil {
			t.Errorf("NormalizeMemLimit(%q) = %q, want an error", in, got)
		}
	}
}

func TestMemLimitMiB(t *testing.T) {
	const gib = 1 << 30
	cases := []struct {
		in    string
		total uint64
		want  int64
	}{
		{"", 8 * gib, 0},
		{"512MB", 0, 512},
		{"50%", 8 * gib, 4096},
		{"33%", 1 * gib, 337}, // whole MiB, rounded down
		{"50%", 0, 0},         // unknown system memory: no limit
	}
	for _, c := range cases {
		if got := MemLimitMiB(c.in, c.total); got != c.want {
			t.Errorf("MemLimitMiB(%q, %d) = %d, want %d", c.in, c.total, got, c.want)
		}
	}
}
