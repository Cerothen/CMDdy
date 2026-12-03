package audit

import (
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
)

func TestLogAndList(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l := New(db)
	uid := int64(1)
	if err := l.Log(&uid, "admin", "site.create", "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := l.LogSystem("caddy.reload", "ok"); err != nil {
		t.Fatal(err)
	}
	// Details are stored verbatim (the UI escapes them); injection-shaped text must not break the insert.
	if err := l.Log(nil, "x'); DROP TABLE audit_logs;--", "login", "<script>alert(1)</script>"); err != nil {
		t.Fatal(err)
	}
	logs, total, err := l.List(0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(logs) != 3 {
		t.Fatalf("total=%d len=%d, want 3", total, len(logs))
	}
	var sys, inj bool
	for _, e := range logs {
		if e.Action == "caddy.reload" && e.Username == "system" && e.UserID == nil {
			sys = true
		}
		if e.Details == "<script>alert(1)</script>" {
			inj = true
		}
	}
	if !sys || !inj {
		t.Fatalf("entries not stored as written: %+v", logs)
	}
	page, total, err := l.List(2, 10)
	if err != nil || total != 3 || len(page) != 1 {
		t.Fatalf("offset page: len=%d total=%d err=%v", len(page), total, err)
	}
}
