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
