package localdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Store is what the engine reads and records.
type Store interface {
	LocalDNSSettings() (models.LocalDNSSettings, error)
	ListLocalDNSServers() ([]models.LocalDNSServer, error)
	ListHosts() ([]models.Host, error)
	LocalDNSRecords(serverID string) ([]models.LocalDNSRecord, error)
	PutLocalDNSRecord(models.LocalDNSRecord) error
	DeleteLocalDNSRecord(serverID, hostname, rtype string) error
	SetLocalDNSServerStatus(id string, at time.Time, errText string) error
}

// Conflict is a record for a synced hostname that CMDdy did not create: it is left alone.
type Conflict struct {
	Host  string `json:"host"`
	Type  string `json:"type"`
	Value string `json:"value"`
	Same  bool   `json:"same"` // it already points where CMDdy would point it
}

// Result is the outcome of one server's sync.
type Result struct {
	ServerID  string     `json:"server_id"`
	Server    string     `json:"server"`
	At        time.Time  `json:"at"`
	Added     int        `json:"added"`
	Removed   int        `json:"removed"`
	Restored  int        `json:"restored"`
	Conflicts []Conflict `json:"conflicts"`
	Skipped   []string   `json:"skipped"`
	Error     string     `json:"error,omitempty"`
}

// Engine syncs every enabled server, on an interval, after applies and on demand.
type Engine struct {
	store Store
	// OnResult is called after each server's sync (notifications).
	OnResult func(Result)
	// newClient and detect are replaced in tests.
	newClient func(models.LocalDNSServer) (Client, error)
	detect    func() string

	mu       sync.Mutex // one sync at a time
	resMu    sync.Mutex
	results  map[string]Result
	lastFull time.Time
	kick     chan struct{}
}

// New creates an engine.
func New(store Store) *Engine {
	return &Engine{store: store, newClient: NewClient, detect: DetectIPv4, results: map[string]Result{}, kick: make(chan struct{}, 1)}
}

// Results returns each server's last sync outcome since CMDdy started.
func (e *Engine) Results() map[string]Result {
	e.resMu.Lock()
	defer e.resMu.Unlock()
	out := make(map[string]Result, len(e.results))
	for k, v := range e.results {
		out[k] = v
	}
	return out
}

// AfterApply queues a sync (debounced) when Sync After Apply is on.
func (e *Engine) AfterApply() {
	if st, err := e.store.LocalDNSSettings(); err == nil && st.SyncOnApply {
		select {
		case e.kick <- struct{}{}:
		default:
		}
	}
}

// Run syncs shortly after start, on the configured interval and after applies, until stop closes.
func (e *Engine) Run(stop <-chan struct{}) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	first := time.After(30 * time.Second)
	var debounce <-chan time.Time
	for {
		select {
		case <-stop:
			return
		case <-first:
			e.SyncAll(context.Background())
		case <-e.kick:
			debounce = time.After(5 * time.Second)
		case <-debounce:
			debounce = nil
			e.SyncAll(context.Background())
		case <-tick.C:
			st, err := e.store.LocalDNSSettings()
			e.resMu.Lock()
			due := err == nil && st.IntervalSeconds > 0 && time.Since(e.lastFull) >= time.Duration(st.IntervalSeconds)*time.Second
			e.resMu.Unlock()
			if due {
				e.SyncAll(context.Background())
			}
		}
	}
}

// SyncAll syncs every enabled server.
func (e *Engine) SyncAll(ctx context.Context) []Result {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resMu.Lock()
	e.lastFull = time.Now()
	e.resMu.Unlock()
	servers, err := e.store.ListLocalDNSServers()
	if err != nil || len(servers) == 0 {
		return []Result{}
	}
	st, names, _, err := e.plan()
	out := []Result{}
	for _, s := range servers {
		if !s.Enabled {
			continue
		}
		out = append(out, e.syncServer(ctx, st, names, s, err))
	}
	return out
}

// Sync syncs one server, enabled or not.
func (e *Engine) Sync(ctx context.Context, s models.LocalDNSServer) Result {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, names, _, err := e.plan()
	return e.syncServer(ctx, st, names, s, err)
}

// Preview returns the hostnames that would be synced, the ones skipped and the addresses used.
func (e *Engine) Preview() (names, skipped []string, ipv4 string, err error) {
	st, names, skipped, err := e.plan()
	if err != nil {
		return nil, nil, "", err
	}
	ipv4 = st.IPv4
	if st.IPMode != models.LocalDNSIPManual {
		ipv4 = e.detect()
	}
	return names, skipped, ipv4, nil
}

func (e *Engine) plan() (models.LocalDNSSettings, []string, []string, error) {
	st, err := e.store.LocalDNSSettings()
	if err != nil {
		return st, nil, nil, err
	}
	hosts, err := e.store.ListHosts()
	if err != nil {
		return st, nil, nil, err
	}
	names, skipped := Hostnames(st, hosts)
	return st, names, skipped, nil
}

// Purge removes every record CMDdy created on a server (before the server is deleted).
func (e *Engine) Purge(ctx context.Context, s models.LocalDNSServer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	ledger, err := e.store.LocalDNSRecords(s.ID)
	if err != nil || len(ledger) == 0 {
		return err
	}
	cl, err := e.newClient(s)
	if err != nil {
		return err
	}
	defer cl.Close(ctx)
	hosts := make([]string, 0, len(ledger))
	for _, r := range ledger {
		hosts = append(hosts, r.Hostname)
	}
	remote, err := cl.List(ctx, hosts)
	if err != nil {
		return err
	}
	idx := index(remote)
	var errs []string
	for _, row := range ledger {
		if cur, ok := idx.find(row); ok {
			if err := cl.Delete(ctx, cur); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", row.Hostname, err))
				continue
			}
		}
		_ = e.store.DeleteLocalDNSRecord(s.ID, row.Hostname, row.Type)
	}
	if err := cl.Apply(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	return joinErrs(errs)
}

func (e *Engine) syncServer(ctx context.Context, st models.LocalDNSSettings, names []string, s models.LocalDNSServer, planErr error) Result {
	res := Result{ServerID: s.ID, Server: s.Name, At: time.Now(), Conflicts: []Conflict{}, Skipped: []string{}}
	err := planErr
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err = e.syncOne(ctx, st, names, s, &res)
		cancel()
	}
	if err != nil {
		res.Error = err.Error()
	}
	_ = e.store.SetLocalDNSServerStatus(s.ID, res.At, res.Error)
	e.resMu.Lock()
	e.results[s.ID] = res
	e.resMu.Unlock()
	if e.OnResult != nil {
		e.OnResult(res)
	}
	return res
}

type rkey struct{ host, typ string }

type remoteIndex map[rkey][]Record

func index(remote []Record) remoteIndex {
	idx := remoteIndex{}
	for _, r := range remote {
		r.Host = strings.TrimSuffix(strings.ToLower(r.Host), ".")
		k := rkey{r.Host, r.Type}
		idx[k] = append(idx[k], r)
	}
	return idx
}

// find returns the server's copy of a ledger row (same name, type and value); the
// server's handle wins, the ledger's fills in where the list has none.
func (idx remoteIndex) find(row models.LocalDNSRecord) (Record, bool) {
	for _, r := range idx[rkey{row.Hostname, row.Type}] {
		if r.Value == row.Value {
			if r.ID == "" {
				r.ID = row.RemoteID
			}
			return r, true
		}
	}
	return Record{}, false
}

func (idx remoteIndex) drop(k rkey, value string) {
	list := idx[k][:0]
	for _, r := range idx[k] {
		if r.Value != value {
			list = append(list, r)
		}
	}
	idx[k] = list
}

func (e *Engine) addresses(st models.LocalDNSSettings, s models.LocalDNSServer) (string, string, error) {
	v4, v6 := s.IPv4, s.IPv6
	if v4 == "" {
		v4 = st.IPv4
		if st.IPMode != models.LocalDNSIPManual {
			v4 = e.detect()
		}
	}
	if v6 == "" {
		v6 = st.IPv6
	}
	if v4 == "" && v6 == "" {
		return "", "", errors.New("no LAN IP address: none was detected, enter one under Sync Settings")
	}
	return v4, v6, nil
}

func (e *Engine) syncOne(ctx context.Context, st models.LocalDNSSettings, names []string, s models.LocalDNSServer, res *Result) error {
	p := ProviderByKey(s.Provider)
	if p == nil {
		return fmt.Errorf("unknown provider %q", s.Provider)
	}
	v4, v6, err := e.addresses(st, s)
	if err != nil {
		return err
	}
	want := map[rkey]string{}
	for _, n := range names {
		if p.needsDomain && !strings.Contains(n, ".") {
			res.Skipped = append(res.Skipped, n)
			continue
		}
		if v4 != "" {
			want[rkey{n, "A"}] = v4
		}
		if v6 != "" {
			want[rkey{n, "AAAA"}] = v6
		}
	}
	ledger, err := e.store.LocalDNSRecords(s.ID)
	if err != nil {
		return err
	}
	cl, err := e.newClient(s)
	if err != nil {
		return err
	}
	defer cl.Close(ctx)
	hostSet := map[string]bool{}
	for k := range want {
		hostSet[k.host] = true
	}
	for _, r := range ledger {
		hostSet[r.Hostname] = true
	}
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	remote, err := cl.List(ctx, hosts)
	if err != nil {
		return err
	}
	idx := index(remote)
	changed := false
	var errs []string
	handled := map[rkey]bool{}
	for _, row := range ledger {
		k := rkey{row.Hostname, row.Type}
		cur, present := idx.find(row)
		if w, ok := want[k]; ok && w == row.Value {
			handled[k] = true
			if present {
				idx.drop(k, row.Value)
				continue
			}
			// Deleted on the server: put it back.
			id, err := cl.Add(ctx, Record{Host: row.Hostname, Type: row.Type, Value: row.Value})
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", row.Hostname, err))
				continue
			}
			changed = true
			res.Restored++
			row.RemoteID = id
			_ = e.store.PutLocalDNSRecord(row)
			continue
		}
		// No longer synced, or the address changed: remove CMDdy's record.
		if present {
			if err := cl.Delete(ctx, cur); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", row.Hostname, err))
				handled[k] = true // don't add a second record beside the one left
				continue
			}
			changed = true
			idx.drop(k, row.Value)
		}
		if err := e.store.DeleteLocalDNSRecord(s.ID, row.Hostname, row.Type); err != nil {
			return err
		}
		res.Removed++
	}
	keys := make([]rkey, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		return keys[i].typ < keys[j].typ
	})
	for _, k := range keys {
		if handled[k] {
			continue
		}
		v := want[k]
		if others := idx[k]; len(others) > 0 {
			vals := make([]string, 0, len(others))
			same := false
			for _, o := range others {
				vals = append(vals, o.Value)
				same = same || o.Value == v
			}
			res.Conflicts = append(res.Conflicts, Conflict{Host: k.host, Type: k.typ, Value: strings.Join(vals, ", "), Same: same})
			continue
		}
		id, err := cl.Add(ctx, Record{Host: k.host, Type: k.typ, Value: v})
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", k.host, err))
			continue
		}
		changed = true
		if err := e.store.PutLocalDNSRecord(models.LocalDNSRecord{ServerID: s.ID, Hostname: k.host, Type: k.typ, Value: v, RemoteID: id}); err != nil {
			return err
		}
		res.Added++
	}
	if changed {
		if err := cl.Apply(ctx); err != nil {
			errs = append(errs, err.Error())
		}
	}
	return joinErrs(errs)
}

func joinErrs(errs []string) error {
	switch {
	case len(errs) == 0:
		return nil
	case len(errs) > 3:
		return fmt.Errorf("%s (and %d more)", strings.Join(errs[:3], "; "), len(errs)-3)
	}
	return errors.New(strings.Join(errs, "; "))
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// Hostnames returns the hostnames to sync from enabled web hosts after the include /
// exclude list, and the entries skipped (wildcards, IP addresses, placeholders).
func Hostnames(st models.LocalDNSSettings, hosts []models.Host) (names, skipped []string) {
	listed := map[int64]bool{}
	for _, id := range st.HostIDs {
		listed[id] = true
	}
	seen := map[string]bool{}
	names, skipped = []string{}, []string{}
	for _, h := range hosts {
		if !h.Enabled || h.Type == "l4" || listed[h.ID] != (st.HostMode == models.LocalDNSInclude) {
			continue
		}
		for _, raw := range strings.FieldsFunc(h.Hostnames, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
			n, ok := cleanHost(raw)
			switch {
			case !ok:
				if !seen["!"+raw] {
					seen["!"+raw] = true
					skipped = append(skipped, raw)
				}
			case !seen[n]:
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	return names, skipped
}

func cleanHost(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	if s == "" || s == "localhost" || len(s) > 253 || !hostRe.MatchString(s) {
		return "", false
	}
	return s, true
}
