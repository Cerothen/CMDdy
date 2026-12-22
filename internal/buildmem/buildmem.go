// Package buildmem runs Go builds (custom Caddy builds and port agent builds) with a
// second, memory-constrained attempt when the first one fails on a host short of RAM.
package buildmem

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Cerothen/CMDdy/internal/sysinfo"
)

const (
	mib = 1 << 20
	// MinLimit is the lowest GOMEMLIMIT the low-memory attempt uses.
	MinLimit = 180 * mib
	// headroomPct of total RAM is left for the OS and the Go linker outside the Go heap.
	headroomPct = 28
	// SwapTipBelow is the total RAM at or below which a failed build suggests adding swap.
	SwapTipBelow = 512 * mib
	// constrainedBelow is the total RAM below which any build failure is retried.
	constrainedBelow = 2048 * mib
	// LowMemMarker starts the log line written when the low-memory attempt begins.
	LowMemMarker = "Retrying in low-memory mode"
)

// Mem is the RAM the build can use.
type Mem struct {
	Total uint64 // bytes; the cgroup limit when it is lower than the host's RAM
	Avail uint64 // bytes; 0 = unknown
	OK    bool
}

// Detect reads the host's RAM and lowers it to a cgroup v2 or v1 memory limit when one applies.
func Detect() Mem {
	total, avail, ok := sysinfo.Memory()
	m := Mem{Total: total, Avail: avail, OK: ok}
	if lim, used, found := cgroupLimit(readFile); found {
		return capByCgroup(m, lim, used)
	}
	return m
}

func readFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

// cgroupLimit returns the memory limit and usage of the current cgroup (v2, then v1).
func cgroupLimit(read func(string) string) (limit, used uint64, ok bool) {
	if lim, ok := parseLimit(read("/sys/fs/cgroup/memory.max")); ok {
		u, _ := parseLimit(read("/sys/fs/cgroup/memory.current"))
		return lim, u, true
	}
	if lim, ok := parseLimit(read("/sys/fs/cgroup/memory/memory.limit_in_bytes")); ok {
		u, _ := parseLimit(read("/sys/fs/cgroup/memory/memory.usage_in_bytes"))
		return lim, u, true
	}
	return 0, 0, false
}

// parseLimit reads a cgroup memory value; "max" and the v1 "unlimited" sentinel are no limit.
func parseLimit(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == 0 || v >= 1<<62 {
		return 0, false
	}
	return v, true
}

// capByCgroup lowers m to a cgroup limit that is below the host's RAM.
func capByCgroup(m Mem, limit, used uint64) Mem {
	if m.OK && limit >= m.Total {
		return m
	}
	m.Total, m.OK = limit, true
	free := uint64(0)
	if used < limit {
		free = limit - used
	}
	if m.Avail == 0 || free < m.Avail {
		m.Avail = free
	}
	return m
}

// Limit is the GOMEMLIMIT for the low-memory attempt: total RAM minus headroom, lowered
// to the available RAM when less is free, and never below MinLimit.
func Limit(m Mem) uint64 {
	if !m.OK || m.Total == 0 {
		return MinLimit
	}
	lim := m.Total / 100 * (100 - headroomPct)
	if m.Avail > 0 && m.Avail < lim {
		lim = m.Avail
	}
	if lim < MinLimit {
		lim = MinLimit
	}
	return lim
}

// LowMemEnv returns env with the low-memory settings: one CPU, eager garbage collection,
// a heap limit, one package at a time and no inlining. xcaddy passes GOFLAGS to its go build.
func LowMemEnv(env []string, m Mem) []string {
	flags := "-p=1 -gcflags=all=-l"
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "GOFLAGS="); ok && strings.TrimSpace(v) != "" {
			flags = strings.TrimSpace(v) + " " + flags
		}
	}
	env = setEnv(env, "CGO_ENABLED", "0")
	env = setEnv(env, "GOMAXPROCS", "1")
	env = setEnv(env, "GOGC", "20")
	env = setEnv(env, "GOMEMLIMIT", strconv.FormatUint(Limit(m)/mib, 10)+"MiB")
	return setEnv(env, "GOFLAGS", flags)
}

// LowMemBuildArgs are the extra go build arguments for a direct low-memory build.
func LowMemBuildArgs() []string { return []string{"-p=1", "-gcflags=all=-l -N"} }

func setEnv(env []string, key, val string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(strings.ToUpper(kv), strings.ToUpper(key)+"=") {
			out = append(out, kv)
		}
	}
	return append(out, key+"="+val)
}

// ShouldRetry reports whether a failed build is worth a low-memory attempt: the compiler
// was killed or ran out of memory, or the host is short of RAM.
func ShouldRetry(log string, m Mem) bool {
	low := strings.ToLower(log)
	for _, s := range []string{"signal: killed", "out of memory", "cannot allocate memory", "oom-kill", "exit status 137"} {
		if strings.Contains(low, s) {
			return true
		}
	}
	return m.OK && m.Total < constrainedBelow
}

// Attempt runs one build with env; low is true for the low-memory attempt.
type Attempt func(ctx context.Context, env []string, low bool) error

// Run runs attempt normally and, when it fails in a way ShouldRetry accepts, once more
// with LowMemEnv. log returns the build output so far; out gets the status lines.
func Run(ctx context.Context, out io.Writer, env []string, log func() string, attempt Attempt) error {
	return run(ctx, out, env, log, attempt, Detect)
}

func run(ctx context.Context, out io.Writer, env []string, log func() string, attempt Attempt, detect func() Mem) error {
	err := attempt(ctx, env, false)
	if err == nil || ctx.Err() != nil {
		return err
	}
	m := detect()
	if !ShouldRetry(log(), m) {
		return err
	}
	fmt.Fprintf(out, "\n%s: the build failed (%v). Total RAM %s, available %s, GOMEMLIMIT %s, GOMAXPROCS=1, GOGC=20, one package at a time.\n\n",
		LowMemMarker, err, Size(m.Total), Size(m.Avail), Size(Limit(m)))
	err2 := attempt(ctx, LowMemEnv(env, m), true)
	if err2 == nil || ctx.Err() != nil {
		return err2
	}
	fmt.Fprintf(out, "\nThe low-memory build failed too (%v). Total RAM %s, available %s.\n", err2, Size(m.Total), Size(m.Avail))
	if m.OK && m.Total <= SwapTipBelow {
		fmt.Fprintln(out, "Tip: this host has 512 MB of RAM or less. Add a swap file (for example 1 GB) and build again.")
	}
	return fmt.Errorf("%w (low-memory retry failed too: total RAM %s, available %s)", err2, Size(m.Total), Size(m.Avail))
}

// Size formats bytes as MiB or GiB ("unknown" for 0).
func Size(b uint64) string {
	switch {
	case b == 0:
		return "unknown"
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
	default:
		return fmt.Sprintf("%d MiB", b/mib)
	}
}
