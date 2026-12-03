package main

import (
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/config"
	"github.com/Cerothen/CMDdy/internal/database"
)

// TestInstalledStateUpgrade: the setup state is recorded in the database once. A
// database from before the flag counts as set up when it has users or hosts or the old
// config.yaml said installed: true; a new, empty one does not. A recorded value wins.
func TestInstalledStateUpgrade(t *testing.T) {
	open := func() *database.DB {
		t.Helper()
		db, err := database.New(filepath.Join(t.TempDir(), "t.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	yes := true

	db := open()
	if installedState(&config.Config{}, db) {
		t.Fatal("new database must not count as installed")
	}
	if inst, set, _ := db.Installed(); inst || !set {
		t.Fatal("installed: false should be recorded")
	}
	// Recorded false wins even once users exist (setup still in progress).
	if _, err := db.CreateUser("val", "x", "viewer"); err != nil {
		t.Fatal(err)
	}
	if installedState(&config.Config{}, db) {
		t.Fatal("a recorded false must win")
	}

	db = open()
	if _, err := db.CreateUser("val", "x", "viewer"); err != nil {
		t.Fatal(err)
	}
	if !installedState(&config.Config{}, db) {
		t.Fatal("an existing setup (users) should count as installed")
	}

	db = open()
	if !installedState(&config.Config{Installed: &yes}, db) {
		t.Fatal("old config.yaml installed: true should carry over")
	}
	if inst, _, _ := db.Installed(); !inst {
		t.Fatal("carried-over state should be recorded")
	}
}
