package localdns

import (
	"context"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

type memStore struct {
	st      models.LocalDNSSettings
	servers []models.LocalDNSServer
	hosts   []models.Host
	ledger  map[string]models.LocalDNSRecord // server|host|type
}

func (m *memStore) LocalDNSSettings() (models.LocalDNSSettings, error)    { return m.st, nil }
func (m *memStore) ListLocalDNSServers() ([]models.LocalDNSServer, error) { return m.servers, nil }
func (m *memStore) ListHosts() ([]models.Host, error)                     { return m.hosts, nil }
func (m *memStore) LocalDNSRecords(id string) ([]models.LocalDNSRecord, error) {
	out := []models.LocalDNSRecord{}
	for _, r := range m.ledger {
		if r.ServerID == id {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname+out[i].Type < out[j].Hostname+out[j].Type })
	return out, nil
}
func (m *memStore) PutLocalDNSRecord(r models.LocalDNSRecord) error {
	m.ledger[r.ServerID+"|"+r.Hostname+"|"+r.Type] = r
	return nil
}
func (m *memStore) DeleteLocalDNSRecord(id, h, t string) error {
	delete(m.ledger, id+"|"+h+"|"+t)
	return nil
}
func (m *memStore) SetLocalDNSServerStatus(string, time.Time, string) error { return nil }

// fakeServer is an in-memory DNS server.
type fakeServer struct {
	recs    []Record
	applied int
	nextID  int
}

func (f *fakeServer) List(context.Context, []string) ([]Record, error) {
	return append([]Record(nil), f.recs...), nil
}
func (f *fakeServer) Add(_ context.Context, r Record) (string, error) {
	f.nextID++
	r.ID = "id" + string(rune('0'+f.nextID))
	f.recs = append(f.recs, r)
	return r.ID, nil
}
func (f *fakeServer) Delete(_ context.Context, r Record) error {
	out := f.recs[:0]
	for _, x := range f.recs {
		if !(x.Host == r.Host && x.Type == r.Type && x.Value == r.Value) {
			out = append(out, x)
		}
	}
	f.recs = out
	return nil
}
func (f *fakeServer) Apply(context.Context) error { f.applied++; return nil }
func (f *fakeServer) Close(context.Context)       {}

func (f *fakeServer) values() map[string]string {
	m := map[string]string{}
	for _, r := range f.recs {
		m[r.Host+"/"+r.Type] = r.Value
	}
	return m
}

func newTestEngine(srv *fakeServer, hosts ...models.Host) (*Engine, *memStore) {
	m := &memStore{
		st:      models.LocalDNSSettings{IPMode: models.LocalDNSIPManual, IPv4: "192.168.1.10"},
		servers: []models.LocalDNSServer{{ID: "s1", Name: "AdGuard", Provider: "adguard", Enabled: true, HostMode: models.LocalDNSExclude, IntervalSeconds: 900, SyncOnApply: true}},
		hosts:   hosts,
		ledger:  map[string]models.LocalDNSRecord{},
	}
	e := New(m)
	e.newClient = func(models.LocalDNSServer) (Client, error) { return srv, nil }
	e.detect = func() string { return "10.0.0.5" }
	return e, m
}

func TestSyncAddsAndLeavesOthersAlone(t *testing.T) {
	srv := &fakeServer{recs: []Record{
		{Host: "nas.home.lan", Type: "A", Value: "192.168.1.50"},   // unrelated
		{Host: "taken.home.lan", Type: "A", Value: "192.168.1.99"}, // someone else's, same name
	}}
	e, m := newTestEngine(srv, models.Host{ID: 1, Enabled: true, Type: "reverse_proxy", Hostnames: "app.home.lan, taken.home.lan, *.wild.lan, 10.0.0.1"})
	res := e.SyncAll(context.Background())[0]
	if res.Error != "" || res.Added != 1 || len(res.Conflicts) != 1 || res.Conflicts[0].Host != "taken.home.lan" || res.Conflicts[0].Same {
		t.Fatalf("result %+v", res)
	}
	v := srv.values()
	if v["app.home.lan/A"] != "192.168.1.10" || v["taken.home.lan/A"] != "192.168.1.99" || v["nas.home.lan/A"] != "192.168.1.50" {
		t.Fatalf("server %v", v)
	}
	if len(m.ledger) != 1 || srv.applied != 1 {
		t.Fatalf("ledger %v applied %d", m.ledger, srv.applied)
	}
	// Nothing changed: no writes, no apply.
	if res = e.SyncAll(context.Background())[0]; res.Added+res.Removed+res.Restored != 0 || srv.applied != 1 {
		t.Fatalf("second sync %+v applied %d", res, srv.applied)
	}
}

func TestSyncIPChangeDriftAndRemoval(t *testing.T) {
	srv := &fakeServer{}
	e, m := newTestEngine(srv, models.Host{ID: 1, Enabled: true, Hostnames: "a.lan"}, models.Host{ID: 2, Enabled: true, Hostnames: "b.lan"})
	e.SyncAll(context.Background())
	// Address changes: CMDdy's records move.
	m.st.IPv4 = "192.168.1.11"
	res := e.SyncAll(context.Background())[0]
	if res.Removed != 2 || res.Added != 2 || srv.values()["a.lan/A"] != "192.168.1.11" {
		t.Fatalf("ip change %+v %v", res, srv.values())
	}
	// Deleted on the server: restored.
	srv.recs = srv.recs[1:]
	if res = e.SyncAll(context.Background())[0]; res.Restored != 1 || len(srv.recs) != 2 {
		t.Fatalf("restore %+v %v", res, srv.recs)
	}
	// b.lan excluded: its record goes, a.lan stays.
	m.servers[0].HostIDs = []int64{2}
	if res = e.SyncAll(context.Background())[0]; res.Removed != 1 || !reflect.DeepEqual(srv.values(), map[string]string{"a.lan/A": "192.168.1.11"}) {
		t.Fatalf("exclude %+v %v", res, srv.values())
	}
	// A record someone else made with CMDdy's address is not CMDdy's to remove.
	srv.recs = append(srv.recs, Record{Host: "b.lan", Type: "A", Value: "192.168.1.11"})
	m.servers[0].HostMode, m.servers[0].HostIDs = models.LocalDNSInclude, []int64{}
	e.SyncAll(context.Background())
	if v := srv.values(); v["b.lan/A"] != "192.168.1.11" || v["a.lan/A"] != "" {
		t.Fatalf("include none %v", v)
	}
}

func TestSyncDetectedIPAndIPv6(t *testing.T) {
	srv := &fakeServer{}
	e, m := newTestEngine(srv, models.Host{ID: 1, Enabled: true, Hostnames: "a.lan"})
	m.st.IPMode, m.st.IPv6 = models.LocalDNSIPAuto, "fd00::10"
	e.SyncAll(context.Background())
	if v := srv.values(); v["a.lan/A"] != "10.0.0.5" || v["a.lan/AAAA"] != "fd00::10" {
		t.Fatalf("values %v", v)
	}
	e.detect = func() string { return "" }
	m.st.IPv6 = ""
	if res := e.SyncAll(context.Background())[0]; res.Error == "" {
		t.Fatal("no address must fail")
	}
}

func TestHostnames(t *testing.T) {
	hosts := []models.Host{
		{ID: 1, Enabled: true, Hostnames: "B.example.com, https://c.example.com:8443/x, example.com."},
		{ID: 2, Enabled: false, Hostnames: "off.example.com"},
		{ID: 3, Enabled: true, Type: "l4", Hostnames: "l4.example.com"},
		{ID: 4, Enabled: true, Hostnames: "*.example.com localhost :8080 b.example.com"},
	}
	names, skipped := Hostnames(models.LocalDNSServer{HostMode: models.LocalDNSExclude}, hosts)
	if !reflect.DeepEqual(names, []string{"b.example.com", "c.example.com", "example.com"}) || len(skipped) != 3 {
		t.Fatalf("names %v skipped %v", names, skipped)
	}
	names, _ = Hostnames(models.LocalDNSServer{HostMode: models.LocalDNSInclude, HostIDs: []int64{4}}, hosts)
	if !reflect.DeepEqual(names, []string{"b.example.com"}) {
		t.Fatalf("include %v", names)
	}
}

// Each server has its own host list and schedule.
func TestSyncPerServerHostsAndSchedule(t *testing.T) {
	srv := &fakeServer{}
	e, m := newTestEngine(srv, models.Host{ID: 1, Enabled: true, Hostnames: "a.lan"}, models.Host{ID: 2, Enabled: true, Hostnames: "b.lan"})
	m.servers = append(m.servers, models.LocalDNSServer{ID: "s2", Name: "Pi-hole", Provider: "pihole", Enabled: true, HostMode: models.LocalDNSInclude, HostIDs: []int64{2}})
	other := &fakeServer{}
	e.newClient = func(s models.LocalDNSServer) (Client, error) {
		if s.ID == "s2" {
			return other, nil
		}
		return srv, nil
	}
	e.SyncAll(context.Background())
	if len(srv.recs) != 2 || !reflect.DeepEqual(other.values(), map[string]string{"b.lan/A": "192.168.1.10"}) {
		t.Fatalf("s1 %v s2 %v", srv.values(), other.values())
	}
	if names, _, ip, _ := e.Preview(m.servers[1]); !reflect.DeepEqual(names, []string{"b.lan"}) || ip != "192.168.1.10" {
		t.Fatalf("preview %v %s", names, ip)
	}
	// s1 just synced; s2 has no interval.
	if e.due(m.servers[0]) || e.due(m.servers[1]) {
		t.Fatal("nothing is due right after a sync")
	}
	e.resMu.Lock()
	r := e.results["s1"]
	r.At = time.Now().Add(-time.Hour)
	e.results["s1"] = r
	e.resMu.Unlock()
	if !e.due(m.servers[0]) {
		t.Fatal("s1 is due after its interval")
	}
	// Only servers with Sync After Apply are synced after an apply.
	got := e.syncWhere(context.Background(), func(s models.LocalDNSServer) bool { return s.SyncOnApply })
	if len(got) != 1 || got[0].ServerID != "s1" {
		t.Fatalf("after apply %+v", got)
	}
}

func TestValidate(t *testing.T) {
	s := models.LocalDNSServer{Provider: "opnsense_unbound", URL: "https://fw.lan/", Config: map[string]string{"key": "k", "secret": "s"}}
	if err := Validate(&s); err != nil || s.URL != "https://fw.lan" || s.Config["skip_tls_verify"] != "no" || s.Name != "OPNsense Unbound" {
		t.Fatalf("%v %+v", err, s)
	}
	for _, bad := range []models.LocalDNSServer{
		{Provider: "nope", URL: "http://x"},
		{Provider: "adguard", URL: "ftp://x", Config: map[string]string{"username": "u", "password": "p"}},
		{Provider: "adguard", URL: "http://x", Config: map[string]string{"username": "u"}},
		{Provider: "technitium", URL: "http://x", Config: map[string]string{"token": "t"}, IPv4: "fd00::1"},
	} {
		if err := Validate(&bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
