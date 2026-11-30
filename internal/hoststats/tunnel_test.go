package hoststats

import (
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
)

func TestTunnelHistoryIsSeparate(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r := New(db)
	r.TunnelTraffic(443, 3, 1000, 5000)
	r.TunnelTraffic(80, 1, 10, 20)
	r.TunnelCheck(true, 2.5)
	r.TunnelCheck(true, 7.5)
	r.TunnelCheck(false, 0)
	r.TunnelState(50, 10)
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	_, tot, err := r.History(TunnelID, "hour")
	if err != nil {
		t.Fatal(err)
	}
	if tot.Requests != 4 || tot.BytesIn != 1010 || tot.BytesOut != 5020 || tot.HcOK != 2 || tot.HcFail != 1 || tot.HcAvgMs != 5 || tot.MaxMs != 7.5 || tot.S2xx != 50 || tot.S5xx != 10 {
		t.Fatalf("tunnel total %+v", tot)
	}
	_, p443, _ := r.History(TunnelPortID(443), "hour")
	if p443.Requests != 3 || p443.BytesOut != 5000 {
		t.Fatalf("port 443 %+v", p443)
	}
	_, hosts, _ := r.History(0, "hour")
	if hosts.Requests != 0 || hosts.BytesIn != 0 {
		t.Fatalf("tunnel rows leaked into the all-hosts total: %+v", hosts)
	}
}
