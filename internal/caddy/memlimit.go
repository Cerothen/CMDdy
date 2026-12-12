package caddy

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var memLimitRe = regexp.MustCompile(`(?i)^(\d{1,8})\s*(mb|mib|m|%)?$`)

// MaxMemLimitMiB caps a memory limit in MiB (16 TiB).
const MaxMemLimitMiB = 16 << 20

// NormalizeMemLimit checks a Caddy memory limit setting and returns it in canonical form:
// "" (no limit), "<n>MB" (MiB) or "<n>%" (of the system's memory, 1-100).
func NormalizeMemLimit(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	m := memLimitRe.FindStringSubmatch(s)
	if m == nil {
		return "", fmt.Errorf("memory limit %q: use a size in MB (512MB), a percentage of the system's memory (50%%) or leave it blank", s)
	}
	n, _ := strconv.Atoi(m[1])
	if m[2] == "%" {
		if n < 1 || n > 100 {
			return "", fmt.Errorf("memory limit %q: the percentage must be between 1 and 100", s)
		}
		return strconv.Itoa(n) + "%", nil
	}
	if n < 1 || n > MaxMemLimitMiB {
		return "", fmt.Errorf("memory limit %q: must be between 1 and %d MB", s, MaxMemLimitMiB)
	}
	return strconv.Itoa(n) + "MB", nil
}

// MemLimitMiB turns a normalized setting into whole MiB. A percentage needs the system's
// total memory in bytes; 0 means none (no limit, or a percentage of unknown memory).
func MemLimitMiB(setting string, totalBytes uint64) int64 {
	if p, ok := strings.CutSuffix(setting, "%"); ok {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil || totalBytes == 0 {
			return 0
		}
		return int64(totalBytes / (1 << 20) * n / 100)
	}
	if v, ok := strings.CutSuffix(setting, "MB"); ok {
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	}
	return 0
}

// SetMemLimit registers a function that returns Caddy's GOMEMLIMIT value ("" = none). It is
// read each time Caddy starts.
func (s *Supervisor) SetMemLimit(fn func() string) {
	s.mu.Lock()
	s.memLimit = fn
	s.mu.Unlock()
}
