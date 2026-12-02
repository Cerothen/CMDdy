package database

import (
	"path/filepath"
	"testing"
)

func TestHasUsersOrHosts(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if has, err := db.HasUsersOrHosts(); err != nil || has {
		t.Fatalf("empty database: %v %v", has, err)
	}
	if _, err := db.CreateUser("val", "x", "viewer"); err != nil {
		t.Fatal(err)
	}
	if has, err := db.HasUsersOrHosts(); err != nil || !has {
		t.Fatalf("with a user: %v %v", has, err)
	}
}

// TestAppState: the installed flag and snapshot limit live in app_state, which a
// config snapshot restore never touches.
func TestAppState(t *testing.T) {
	dir := t.TempDir()
	db, err := New(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if inst, set, err := db.Installed(); err != nil || inst || set {
		t.Fatalf("new database: installed=%v set=%v err=%v", inst, set, err)
	}
	if db.SnapshotKeep() != DefaultSnapshotKeep {
		t.Fatalf("default keep = %d", db.SnapshotKeep())
	}
	snap := filepath.Join(dir, "snap.db")
	if err := db.SnapshotConfig(snap); err != nil {
		t.Fatal(err)
	}
	if err := db.SetInstalled(true); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSnapshotKeep(7); err != nil {
		t.Fatal(err)
	}
	if err := db.RestoreConfig(snap); err != nil {
		t.Fatal(err)
	}
	if inst, set, _ := db.Installed(); !inst || !set {
		t.Fatal("a restore must not reset the installed flag")
	}
	if db.SnapshotKeep() != 7 {
		t.Fatalf("keep = %d after restore", db.SnapshotKeep())
	}
	if err := db.SetInstalled(false); err != nil {
		t.Fatal(err)
	}
	if inst, set, _ := db.Installed(); inst || !set {
		t.Fatal("installed should be explicitly false")
	}
}
