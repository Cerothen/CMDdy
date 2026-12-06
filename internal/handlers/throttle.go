package handlers

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// failThrottle slows down password guessing: after too many failed sign-ins for one user
// name (or from one address) within the window, sign-in is refused for a while. Behind a
// reverse proxy every visitor may share one address, so that limit is higher.
type failThrottle struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

const (
	throttleWindow  = 15 * time.Minute
	throttlePerUser = 8
	throttlePerAddr = 30
)

var loginThrottle = &failThrottle{fails: map[string][]time.Time{}}

func throttleKeys(r *http.Request, user string) []string {
	addr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		addr = r.RemoteAddr
	}
	return []string{"u:" + strings.ToLower(strings.TrimSpace(user)), "a:" + addr}
}

func (t *failThrottle) prune(k string, now time.Time) []time.Time {
	list := t.fails[k]
	i := 0
	for i < len(list) && now.Sub(list[i]) > throttleWindow {
		i++
	}
	list = list[i:]
	if len(list) == 0 {
		delete(t.fails, k)
	} else {
		t.fails[k] = list
	}
	return list
}

// blocked returns how long sign-in is refused (0 = allowed).
func (t *failThrottle) blocked(r *http.Request, user string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	var wait time.Duration
	for _, k := range throttleKeys(r, user) {
		limit := throttlePerUser
		if strings.HasPrefix(k, "a:") {
			limit = throttlePerAddr
		}
		list := t.prune(k, now)
		if len(list) >= limit {
			// Locked until the oldest counted failure leaves the window.
			if w := throttleWindow - now.Sub(list[len(list)-limit]); w > wait {
				wait = w
			}
		}
	}
	return wait
}

func (t *failThrottle) fail(r *http.Request, user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	for _, k := range throttleKeys(r, user) {
		t.prune(k, now)
		t.fails[k] = append(t.fails[k], now)
		if len(t.fails[k]) > 100 {
			t.fails[k] = t.fails[k][len(t.fails[k])-100:]
		}
	}
	if len(t.fails) > throttleMaxKeys {
		t.shrink(now)
	}
}

// throttleMaxKeys bounds memory under a spray of user names.
const throttleMaxKeys = 10000

// shrink drops expired entries, then the ones that are not locked. Locked names
// and addresses stay locked: a flood of new names can't wipe a lockout.
func (t *failThrottle) shrink(now time.Time) {
	for k := range t.fails {
		t.prune(k, now)
	}
	if len(t.fails) <= throttleMaxKeys {
		return
	}
	for k, list := range t.fails {
		limit := throttlePerUser
		if strings.HasPrefix(k, "a:") {
			limit = throttlePerAddr
		}
		if len(list) < limit {
			delete(t.fails, k)
		}
	}
}
