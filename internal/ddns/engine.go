package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Store is what the engine reads and records.
type Store interface {
	DDNSSettings() (models.DDNSSettings, error)
	ListDDNSLookups() ([]models.DDNSLookup, error)
	ListDDNSUpdaters() ([]models.DDNSUpdater, error)
	GetDNSProviderConfig(id int64) (*models.DNSProviderConfig, error)
	SetDDNSUpdaterStatus(id, ipv4, ipv6, errText string, at time.Time) error
	CurrentDDNSIP(family int) string
	AddDDNSIPChange(models.DDNSIPChange) error
	PruneDDNSIPHistory(before time.Time) error
}

// LookupResult is a lookup's last answer.
type LookupResult struct {
	Answer
	At    time.Time `json:"at"`
	Error string    `json:"error,omitempty"`
}

// UpdateResult is an updater's last attempt.
type UpdateResult struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	At      time.Time `json:"at"`
	IPv4    string    `json:"ipv4,omitempty"`
	IPv6    string    `json:"ipv6,omitempty"`
	Updated bool      `json:"updated"`
	Error   string    `json:"error,omitempty"`
}

// Engine checks the public IP on an interval and updates the records that need it.
type Engine struct {
	store  Store
	tunnel Tunnel
	// OnIPChange is called when the public IP changed, with the updates that followed.
	OnIPChange func(models.DDNSIPChange, []UpdateResult)
	// OnUpdate is called after every update attempt (failure notifications).
	OnUpdate func(UpdateResult)
	// update and lookup are replaced in tests.
	update func(ctx context.Context, method, provider string, creds map[string]string, t Target) error
	lookup func(ctx context.Context, l models.DDNSLookup, tun Tunnel) (Answer, error)

	run      sync.Mutex // one cycle at a time
	mu       sync.Mutex
	lookups  map[string]LookupResult
	updates  map[string]UpdateResult
	fails    map[string]int // updater ID -> failures in a row
	nextTry  map[string]time.Time
	lastRun  time.Time
	lastFull time.Time // last forced re-send of every record (drift check)
	pruned   time.Time
}

// New creates an engine.
func New(store Store, tun Tunnel) *Engine {
	return &Engine{store: store, tunnel: tun, update: Update, lookup: Lookup,
		lookups: map[string]LookupResult{}, updates: map[string]UpdateResult{}, fails: map[string]int{}, nextTry: map[string]time.Time{}}
}

// Results returns the last lookup answers and update attempts since CMDdy started.
func (e *Engine) Results() (map[string]LookupResult, map[string]UpdateResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := make(map[string]LookupResult, len(e.lookups))
	for k, v := range e.lookups {
		l[k] = v
	}
	u := make(map[string]UpdateResult, len(e.updates))
	for k, v := range e.updates {
		u[k] = v
	}
	return l, u
}

// Run checks shortly after start and then on the configured interval until stop closes.
func (e *Engine) Run(stop <-chan struct{}) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	first := time.After(20 * time.Second)
	for {
		select {
		case <-stop:
			return
		case <-first:
		case <-tick.C:
			st, err := e.store.DDNSSettings()
			e.mu.Lock()
			due := err == nil && st.IntervalSeconds > 0 && time.Since(e.lastRun) >= time.Duration(st.IntervalSeconds)*time.Second
			e.mu.Unlock()
			if !due {
				continue
			}
		}
		e.Cycle(context.Background(), false, "")
	}
}

// Ordered returns the enabled lookups of a family in the order they are tried: the SSH
// tunnel's server first while the tunnel is enabled, tunnel lookups left out otherwise.
func (e *Engine) Ordered(all []models.DDNSLookup, family int) []models.DDNSLookup {
	tunOn := e.tunnel != nil && e.tunnel.Enabled()
	var tun, web []models.DDNSLookup
	for _, l := range all {
		if !l.Enabled || l.Family != family {
			continue
		}
		if l.Kind == models.DDNSLookupTunnel {
			if tunOn {
				tun = append(tun, l)
			}
			continue
		}
		web = append(web, l)
	}
	return append(tun, web...)
}

func (e *Engine) runLookup(ctx context.Context, l models.DDNSLookup) (Answer, error) {
	ans, err := e.lookup(ctx, l, e.tunnel)
	r := LookupResult{Answer: ans, At: time.Now()}
	r.Raw = ""
	if err != nil {
		r.Error = err.Error()
	}
	e.mu.Lock()
	e.lookups[l.ID] = r
	e.mu.Unlock()
	return ans, err
}

// PublicIP asks the lookups of a family in order; the first good answer wins (with
// Cross-Check, the first two good answers must agree).
func (e *Engine) PublicIP(ctx context.Context, all []models.DDNSLookup, family int, crossCheck bool) (string, string, error) {
	var first Answer
	var errs []string
	for _, l := range e.Ordered(all, family) {
		ans, err := e.runLookup(ctx, l)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", l.Name, err))
			continue
		}
		if !crossCheck {
			return ans.IP, ans.Source, nil
		}
		if first.IP == "" {
			first = ans
			continue
		}
		if ans.IP != first.IP {
			return "", "", fmt.Errorf("lookups disagree: %s says %s, %s says %s", first.Source, first.IP, ans.Source, ans.IP)
		}
		return ans.IP, first.Source + " + " + ans.Source, nil
	}
	if crossCheck && first.IP != "" {
		return "", "", fmt.Errorf("only %s answered; Cross-Check needs two lookups to agree", first.Source)
	}
	if len(errs) == 0 {
		return "", "", fmt.Errorf("no enabled IPv%d lookup", family)
	}
	return "", "", errors.New(strings.Join(errs, "; "))
}

// Check runs the lookups, records IP changes and returns the current addresses.
func (e *Engine) Check(ctx context.Context) (ip4, ip6 string, errs []string) {
	e.run.Lock()
	defer e.run.Unlock()
	ip4, ip6, errs, changes := e.checkChanges(ctx)
	if e.OnIPChange != nil {
		for _, c := range changes {
			e.OnIPChange(c, nil)
		}
	}
	return ip4, ip6, errs
}

func (e *Engine) checkChanges(ctx context.Context) (string, string, []string, []models.DDNSIPChange) {
	st, _ := e.store.DDNSSettings()
	all, err := e.store.ListDDNSLookups()
	if err != nil {
		return "", "", []string{err.Error()}, nil
	}
	var errs []string
	var changes []models.DDNSIPChange
	ips := map[int]string{}
	for _, fam := range []int{4, 6} {
		if len(e.Ordered(all, fam)) == 0 {
			continue
		}
		ip, src, err := e.PublicIP(ctx, all, fam, st.CrossCheck)
		if err != nil {
			errs = append(errs, fmt.Sprintf("IPv%d: %v", fam, err))
			continue
		}
		ips[fam] = ip
		if old := e.store.CurrentDDNSIP(fam); old != ip {
			c := models.DDNSIPChange{Time: time.Now(), Family: fam, Old: old, New: ip, Source: src}
			if err := e.store.AddDDNSIPChange(c); err != nil {
				errs = append(errs, err.Error())
			}
			changes = append(changes, c)
		}
	}
	return ips[4], ips[6], errs, changes
}

// Cycle checks the public IP and updates every enabled updater whose records need it;
// force sends every record again (Update Now), onlyID limits it to one updater.
func (e *Engine) Cycle(ctx context.Context, force bool, onlyID string) []UpdateResult {
	e.run.Lock()
	defer e.run.Unlock()
	st, err := e.store.DDNSSettings()
	if err != nil {
		return nil
	}
	now := time.Now()
	e.mu.Lock()
	e.lastRun = now
	drift := st.DriftHours > 0 && now.Sub(e.lastFull) >= time.Duration(st.DriftHours)*time.Hour
	if drift && onlyID == "" {
		e.lastFull = now
	}
	prune := now.Sub(e.pruned) >= 24*time.Hour
	if prune {
		e.pruned = now
	}
	e.mu.Unlock()
	if prune && st.HistoryDays > 0 {
		_ = e.store.PruneDDNSIPHistory(now.AddDate(0, 0, -st.HistoryDays))
	}
	ip4, ip6, _, changes := e.checkChanges(ctx)
	all, _ := e.store.ListDDNSLookups()
	updaters, err := e.store.ListDDNSUpdaters()
	if err != nil {
		return nil
	}
	out := []UpdateResult{}
	for _, u := range updaters {
		if (onlyID != "" && u.ID != onlyID) || (onlyID == "" && !u.Enabled) || len(u.Records) == 0 {
			continue
		}
		v4, v6 := ip4, ip6
		if u.LookupID != "" {
			for _, l := range all {
				if l.ID == u.LookupID {
					if ans, err := e.runLookup(ctx, l); err == nil {
						if l.Family == 4 {
							v4 = ans.IP
						} else {
							v6 = ans.IP
						}
					}
				}
			}
		}
		if !force && !drift && !e.needs(u, v4, v6, now) {
			continue
		}
		out = append(out, e.updateOne(ctx, u, v4, v6))
	}
	if e.OnIPChange != nil {
		for _, c := range changes {
			e.OnIPChange(c, out)
		}
	}
	return out
}

// needs reports whether an updater's records are behind, and not waiting out a backoff.
func (e *Engine) needs(u models.DDNSUpdater, v4, v6 string, now time.Time) bool {
	e.mu.Lock()
	next := e.nextTry[u.ID]
	e.mu.Unlock()
	if now.Before(next) {
		return false
	}
	if u.LastErr != "" {
		return true
	}
	for _, r := range u.Records {
		if (r.Type == "A" && v4 != "" && v4 != u.LastIPv4) || (r.Type == "AAAA" && v6 != "" && v6 != u.LastIPv6) {
			return true
		}
	}
	return false
}

// Credentials returns an updater's credentials and libdns provider: from the DNS-01
// provider under Certificates, or its own (static) settings.
func (e *Engine) Credentials(u models.DDNSUpdater) (string, map[string]string, error) {
	if u.Method != models.DDNSMethodLibdns || u.DNSProviderID == 0 {
		return u.Provider, u.Config, nil
	}
	p, err := e.store.GetDNSProviderConfig(u.DNSProviderID)
	if err != nil || p == nil {
		return "", nil, errors.New("the DNS provider it uses (Certificates) no longer exists")
	}
	creds := map[string]string{}
	if err := json.Unmarshal([]byte(p.Credentials), &creds); err != nil {
		return "", nil, fmt.Errorf("credentials of %s: %v", p.Name, err)
	}
	return p.Provider, creds, nil
}

func (e *Engine) updateOne(ctx context.Context, u models.DDNSUpdater, v4, v6 string) UpdateResult {
	res := UpdateResult{ID: u.ID, Name: u.Name, At: time.Now(), IPv4: v4, IPv6: v6}
	provider, creds, err := e.Credentials(u)
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		err = e.update(ctx, u.Method, provider, creds, Target{Zone: u.Zone, TTL: u.TTL, Records: u.Records, IPv4: v4, IPv6: v6})
		cancel()
	}
	e.mu.Lock()
	if err != nil {
		res.Error = err.Error()
		e.fails[u.ID]++
		// Back off 1, 2, 4... minutes, at most an hour, so a broken updater doesn't hammer the API.
		wait := time.Minute << min(e.fails[u.ID]-1, 6)
		e.nextTry[u.ID] = res.At.Add(min(wait, time.Hour))
	} else {
		res.Updated = true
		delete(e.fails, u.ID)
		delete(e.nextTry, u.ID)
	}
	e.updates[u.ID] = res
	e.mu.Unlock()
	_ = e.store.SetDDNSUpdaterStatus(u.ID, v4, v6, res.Error, res.At)
	if e.OnUpdate != nil {
		e.OnUpdate(res)
	}
	return res
}

// Records lists the records an updater sets, for its preview.
func Records(u models.DDNSUpdater, v4, v6 string) []string {
	out := []string{}
	for _, r := range u.Records {
		ip := v4
		if r.Type == "AAAA" {
			ip = v6
		}
		if ip == "" {
			ip = "(no address)"
		}
		out = append(out, fmt.Sprintf("%s %s %s", r.Name, r.Type, ip))
	}
	sort.Strings(out)
	return out
}
