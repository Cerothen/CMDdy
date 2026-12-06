package database

import (
	"path/filepath"
	"testing"
)

func TestUserThemeIncludesConfigAdmin(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// User id 0 is the config.yaml admin, which has no users row.
	if err := db.SetUserTheme(0, "amoled"); err != nil {
		t.Fatal(err)
	}
	if got := db.GetUserTheme(0); got != "amoled" {
		t.Errorf("config admin theme = %q, want amoled", got)
	}
	id, err := db.CreateUser("bob", "x", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserTheme(id, "frost"); err != nil {
		t.Fatal(err)
	}
	if got := db.GetUserTheme(id); got != "frost" {
		t.Errorf("user theme = %q, want frost", got)
	}
	if got := db.GetUserTheme(0); got != "amoled" {
		t.Errorf("config admin theme changed to %q", got)
	}
}
