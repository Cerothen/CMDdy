package caddy

import (
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestSiteStatsSkipsMaintenanceErrors(t *testing.T) {
	tr := NewSiteStatsTracker()
	tr.RecordLogLine(`{"logger":"http.log.access.log0","request":{"host":"m.example.com","uri":"/"},"duration":0.01,"size":10,"status":503,"cmddy_event":"maintenance"}`)
	tr.RecordLogLine(`{"logger":"http.log.access.log0","request":{"host":"m.example.com","uri":"/"},"duration":0.01,"size":10,"status":502}`)
	st := tr.Snapshot([]models.Host{{ID: 1, Name: "m", Hostnames: "m.example.com"}})
	if len(st) != 1 || st[0].Accesses != 2 || st[0].Errors != 1 {
		t.Fatalf("stats %+v", st)
	}
}
