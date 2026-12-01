package database

import (
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestUpdateSettingsRoundTrip(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "u.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := db.GetUpdateSettings(); got != models.DefaultUpdateSettings() {
		t.Errorf("default = %+v, want %+v", got, models.DefaultUpdateSettings())
	}
	in := models.UpdateSettings{Mode: models.UpdateAuto, Channel: models.UpdatePrerelease, IntervalHours: 6}
	if err := db.SaveUpdateSettings(in); err != nil {
		t.Fatal(err)
	}
	if got := db.GetUpdateSettings(); got != in {
		t.Errorf("saved %+v, read %+v", in, got)
	}
}
