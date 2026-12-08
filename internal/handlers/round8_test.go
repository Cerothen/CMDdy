package handlers

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestDiffLines(t *testing.T) {
	a := "a\nb\nc\nd\ne\nf\ng\nh\n"
	b := "a\nb\nX\nd\ne\nf\ng\nh\nnew\n"
	d := diffLines(a, b, 1)
	if d.Added != 2 || d.Removed != 1 {
		t.Fatalf("added %d removed %d", d.Added, d.Removed)
	}
	var ops string
	for _, l := range d.Lines {
		ops += l.Op
	}
	if ops != "~ -+ ~ +" {
		t.Fatalf("ops %q %+v", ops, d.Lines)
	}
	if same := diffLines(a, a, 3); same.Added+same.Removed != 0 || len(same.Lines) != 0 {
		t.Fatalf("identical texts: %+v", same)
	}
	if fresh := diffLines("", "x\ny", 3); fresh.Added != 2 {
		t.Fatalf("new file: %+v", fresh)
	}
}

func TestDowntime(t *testing.T) {
	now := time.Now()
	from := now.Add(-24 * time.Hour)
	ev := func(ago time.Duration, s string) models.HealthEvent {
		return models.HealthEvent{Time: now.Add(-ago), State: s}
	}
	// newest first: down 2h ago (still down), up 5h ago after a down at 6h
	evs := []models.HealthEvent{ev(2*time.Hour, "down"), ev(5*time.Hour, "up"), ev(6*time.Hour, "down")}
	o, d, last := downtime(evs, from, now, true, nil)
	if o != 2 || d < 3*3600-5 || d > 3*3600+5 || last == nil {
		t.Fatalf("outages %d down %d", o, d)
	}
	// already down when the window started
	o, d, _ = downtime([]models.HealthEvent{ev(23*time.Hour, "up")}, from, now, false, nil)
	if o != 0 || d < 3595 || d > 3605 {
		t.Fatalf("carry-in: %d %d", o, d)
	}
}

func TestSnapshotRestore(t *testing.T) {
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "cc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	host := &models.Host{Name: "one", Hostnames: "one.example.com", Type: "reverse_proxy", Enabled: true, DestHost: "10.0.0.1", DestPort: "80"}
	if _, err := db.CreateHost(host); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(tmp, "snap.db")
	if err := db.SnapshotConfig(snap); err != nil {
		t.Fatal(err)
	}
	hosts, _ := db.ListHosts()
	hosts[0].Name = "changed"
	if err := db.UpdateHost(&hosts[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateHost(&models.Host{Name: "two", Hostnames: "two.example.com", Type: "reverse_proxy", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.RestoreConfig(snap); err != nil {
		t.Fatal(err)
	}
	hosts, _ = db.ListHosts()
	if len(hosts) != 1 || hosts[0].Name != "one" || !hosts[0].Pending {
		t.Fatalf("after restore: %+v", hosts)
	}
	// the DB is still usable and writable afterwards
	if _, err := db.CreateHost(&models.Host{Name: "three", Hostnames: "three.example.com", Type: "reverse_proxy", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.BackupTo(filepath.Join(tmp, "full.db")); err != nil {
		t.Fatal(err)
	}
}

func TestNotifyMasking(t *testing.T) {
	stored := models.NotifyChannel{ID: "a", Provider: "email", Config: map[string]string{"host": "smtp", "password": "pw"}}
	m := maskChannel(stored)
	if m.Config["password"] != secretMask || m.Config["host"] != "smtp" || stored.Config["password"] != "pw" {
		t.Fatalf("mask %+v", m)
	}
	back := unmaskChannel(m, stored)
	if back.Config["password"] != "pw" {
		t.Fatalf("unmask %+v", back)
	}
	// A mask left after switching provider is not filled from the other provider.
	other := models.NotifyChannel{ID: "a", Provider: "ntfy", Config: map[string]string{"token": secretMask}}
	if got := unmaskChannel(other, stored); got.Config["token"] != "" {
		t.Fatalf("cross-provider unmask %+v", got)
	}
}

func TestNotifyWhenPatch(t *testing.T) {
	days := 30
	p := notifyWhenPatch{Events: map[string]bool{models.NotifyNewBan: true, models.NotifyBackendUp: false}, CertDays: &days}
	w := models.DefaultNotifyWhen()
	w.RepeatSeconds = 60
	got := p.apply(w)
	if !got.Wants(models.NotifyNewBan) || got.Wants(models.NotifyBackendUp) || !got.Wants(models.NotifyBackendDown) {
		t.Fatalf("events %v", got.Events)
	}
	if got.CertDays != 30 || got.RepeatSeconds != 60 || got.SpikeErrors != w.SpikeErrors {
		t.Fatalf("thresholds %+v", got)
	}
}
