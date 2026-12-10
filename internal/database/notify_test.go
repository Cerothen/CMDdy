package database

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestSchemaNotifyChannelsFromSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := models.LegacyNotifySettings{
		Channels: []models.LegacyNotifyChannel{
			{ID: "ch1", Name: "Mail", Type: "email", Enabled: true, SMTPHost: "smtp.example.com", SMTPPort: 465, Security: "tls",
				Password: "secret", From: "a@example.com", To: "b@example.com"},
			{ID: "ch2", Name: "Phone", Type: "ntfy", Enabled: false, URL: "https://ntfy.sh/x", Token: "tk", Events: []string{models.NotifyCaddyCrash, models.NotifyApplyFailed}},
		},
		Events:   map[string]bool{models.NotifyBackendDown: true, models.NotifyCaddyCrash: true},
		CertDays: 21, RepeatSeconds: 60, BanDigestSeconds: 120, SpikeErrors: 7, SpikePercent: 3,
	}
	sealed, err := db.sealJSON(legacy)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE notify_history`, `DROP TABLE notify_channel_events`, `DROP TABLE notify_channels`, `PRAGMA user_version = 7`} {
		if _, err := db.conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.conn.Exec(`UPDATE global_settings SET notify_settings = ? WHERE id = 1`, sealed); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	list, err := db.ListNotifyChannels()
	if err != nil || len(list) != 2 {
		t.Fatalf("channels %+v %v", list, err)
	}
	mail, phone := list[0], list[1]
	if mail.Provider != "email" || mail.Config["host"] != "smtp.example.com" || mail.Config["port"] != "465" || mail.Config["password"] != "secret" ||
		mail.Config["security"] != "tls" || !mail.Enabled {
		t.Errorf("email channel %+v", mail)
	}
	// No own events: every event turned on globally, with the global thresholds.
	if len(mail.When.Events) != 2 || !mail.When.Wants(models.NotifyBackendDown) || mail.When.CertDays != 21 || mail.When.RepeatSeconds != 60 ||
		mail.When.BanDigestSeconds != 120 || mail.When.SpikeErrors != 7 || mail.When.SpikePercent != 3 {
		t.Errorf("email when %+v", mail.When)
	}
	// Own events: only those also turned on globally.
	if phone.Provider != "ntfy" || phone.Enabled || phone.Config["token"] != "tk" || len(phone.When.Events) != 1 || !phone.When.Wants(models.NotifyCaddyCrash) {
		t.Errorf("ntfy channel %+v", phone)
	}
	var raw string
	_ = db.conn.QueryRow(`SELECT notify_settings FROM global_settings WHERE id = 1`).Scan(&raw)
	if raw != "" {
		t.Error("legacy settings not cleared")
	}
	_ = db.conn.QueryRow(`SELECT config FROM notify_channels WHERE id = 'ch1'`).Scan(&raw)
	if len(raw) < len(sealedPrefix) || raw[:len(sealedPrefix)] != sealedPrefix {
		t.Errorf("channel config not sealed: %q", raw)
	}
}

func TestNotifyChannelsAndHistory(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := db.SaveNotifyChannel(models.NotifyChannel{Name: "hook", Provider: "webhook", Enabled: true,
		Config: map[string]string{"url": "https://x"}, Colour: "bogus", When: models.NotifyWhen{Events: []string{models.NotifyTunnel, "nope"}}})
	if err != nil {
		t.Fatal(err)
	}
	if c.ID == "" || c.Colour != "" || len(c.When.Events) != 1 || c.When.CertDays != 14 {
		t.Fatalf("saved %+v", c)
	}
	old := time.Now().AddDate(0, 0, -40)
	for _, h := range []models.NotifyHistory{{ChannelID: c.ID, Kind: "tunnel", Title: "old", Time: old},
		{ChannelID: c.ID, Kind: "tunnel", Title: "new", Error: "boom"}, {ChannelID: "gone", Kind: "x"}} {
		if err := db.AddNotifyHistory(h); err != nil {
			t.Fatal(err)
		}
	}
	items, total, err := db.NotifyHistory(c.ID, 10, 0)
	if err != nil || total != 2 || items[0].Title != "new" || items[0].Channel != "hook" {
		t.Fatalf("history %+v %d %v", items, total, err)
	}
	if sent, failed, err := db.NotifyHistoryCounts(time.Now().Add(-time.Hour)); err != nil || failed != 1 || sent != 0 {
		t.Fatalf("counts sent %d failed %d %v", sent, failed, err)
	}
	got, _ := db.GetNotifyChannel(c.ID)
	if got.LastSent == nil || got.LastError != "boom" {
		t.Fatalf("last sent %+v", got)
	}
	if db.NotifyHistoryDays() != models.DefaultNotifyHistoryDays {
		t.Fatal("default retention")
	}
	if err := db.SetNotifyHistoryDays(0); err == nil {
		t.Fatal("0 days accepted")
	}
	if err := db.SetNotifyHistoryDays(7); err != nil || db.NotifyHistoryDays() != 7 {
		t.Fatal("set retention")
	}
	if n, err := db.PruneNotifyHistory(time.Now().AddDate(0, 0, -7)); err != nil || n != 1 {
		t.Fatalf("prune %d %v", n, err)
	}
	if err := db.DeleteNotifyChannel(c.ID); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := db.NotifyHistory("", 10, 0); total != 0 {
		t.Fatal("history not deleted with its channel")
	}
	if err := db.DeleteNotifyChannel(c.ID); !IsNotifyChannelNotFound(err) {
		t.Fatalf("delete missing: %v", err)
	}
}
