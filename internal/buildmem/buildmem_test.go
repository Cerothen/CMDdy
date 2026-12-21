package buildmem

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestLimit(t *testing.T) {
	cases := []struct {
		name     string
		m        Mem
		min, max uint64
	}{
		{"256 MB", Mem{Total: 256 * mib, Avail: 200 * mib, OK: true}, MinLimit, 185 * mib},
		{"512 MB", Mem{Total: 512 * mib, Avail: 400 * mib, OK: true}, 360 * mib, 370 * mib},
		{"512 MB little free", Mem{Total: 512 * mib, Avail: 250 * mib, OK: true}, 250 * mib, 250 * mib},
		{"large host", Mem{Total: 16 << 30, Avail: 12 << 30, OK: true}, 11 << 30, 12 << 30},
		{"unknown", Mem{}, MinLimit, MinLimit},
		{"floor", Mem{Total: 128 * mib, Avail: 50 * mib, OK: true}, MinLimit, MinLimit},
	}
	for _, c := range cases {
		if got := Limit(c.m); got < c.min || got > c.max {
			t.Errorf("%s: Limit = %d MiB, want %d..%d MiB", c.name, got/mib, c.min/mib, c.max/mib)
		}
	}
}

func TestCgroupCap(t *testing.T) {
	files := map[string]string{"/sys/fs/cgroup/memory.max": "536870912\n", "/sys/fs/cgroup/memory.current": "134217728\n"}
	lim, used, ok := cgroupLimit(func(p string) string { return files[p] })
	if !ok || lim != 512*mib || used != 128*mib {
		t.Fatalf("cgroupLimit = %d %d %v", lim, used, ok)
	}
	m := capByCgroup(Mem{Total: 8 << 30, Avail: 6 << 30, OK: true}, lim, used)
	if m.Total != 512*mib || m.Avail != 384*mib {
		t.Fatalf("capByCgroup = %+v", m)
	}
	if got := Limit(m); got != 368*mib && (got < 360*mib || got > 384*mib) {
		t.Errorf("Limit under cgroup = %d MiB", got/mib)
	}
	// No limit ("max") and v1's unlimited sentinel.
	files = map[string]string{"/sys/fs/cgroup/memory.max": "max\n", "/sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712"}
	if _, _, ok := cgroupLimit(func(p string) string { return files[p] }); ok {
		t.Error("unlimited cgroup reported a limit")
	}
	// A cgroup limit above the host's RAM changes nothing.
	host := Mem{Total: 1 << 30, Avail: 512 * mib, OK: true}
	if got := capByCgroup(host, 4<<30, 0); got != host {
		t.Errorf("capByCgroup raised the host = %+v", got)
	}
}

func TestLowMemEnv(t *testing.T) {
	env := LowMemEnv([]string{"PATH=/bin", "GOFLAGS=-modcacherw", "GOMAXPROCS=8"}, Mem{Total: 512 * mib, Avail: 400 * mib, OK: true})
	joined := strings.Join(env, "\n")
	for _, want := range []string{"GOMAXPROCS=1", "GOGC=20", "GOMEMLIMIT=368MiB", "CGO_ENABLED=0", "GOFLAGS=-modcacherw -p=1 -gcflags=all=-l"} {
		if !strings.Contains(joined, want) {
			t.Errorf("env lacks %q:\n%s", want, joined)
		}
	}
	if strings.Count(joined, "GOMAXPROCS=") != 1 {
		t.Errorf("GOMAXPROCS set twice:\n%s", joined)
	}
}

func TestRunRetries(t *testing.T) {
	small := func() Mem { return Mem{Total: 256 * mib, Avail: 100 * mib, OK: true} }
	var out bytes.Buffer
	calls := 0
	var lowEnv []string
	err := run(context.Background(), &out, []string{"A=1"}, func() string { return "compile: signal: killed" },
		func(_ context.Context, env []string, low bool) error {
			calls++
			if !low {
				return errors.New("exit status 1")
			}
			lowEnv = env
			return nil
		}, small)
	if err != nil || calls != 2 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	if !strings.Contains(out.String(), LowMemMarker) || !strings.Contains(out.String(), "GOMEMLIMIT 180 MiB") {
		t.Errorf("status line missing: %s", out.String())
	}
	if !strings.Contains(strings.Join(lowEnv, " "), "GOMAXPROCS=1") {
		t.Errorf("low env = %v", lowEnv)
	}

	// Both attempts fail on a tiny host: the swap tip is shown.
	out.Reset()
	err = run(context.Background(), &out, nil, func() string { return "" },
		func(context.Context, []string, bool) error { return errors.New("exit status 2") }, small)
	if err == nil || !strings.Contains(out.String(), "swap") || !strings.Contains(err.Error(), "256 MiB") {
		t.Errorf("err=%v out=%s", err, out.String())
	}

	// A large host and an ordinary compile error: no retry.
	calls = 0
	big := func() Mem { return Mem{Total: 16 << 30, Avail: 8 << 30, OK: true} }
	_ = run(context.Background(), &out, nil, func() string { return "undefined: foo" },
		func(context.Context, []string, bool) error { calls++; return errors.New("exit status 1") }, big)
	if calls != 1 {
		t.Errorf("retried a plain compile error on a large host (%d calls)", calls)
	}
}
