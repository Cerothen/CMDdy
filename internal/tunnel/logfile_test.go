package tunnel

import (
	"os"
	"testing"

	"github.com/Cerothen/CMDdy/internal/logfile"
	"github.com/Cerothen/CMDdy/internal/testlog"
)

func TestLogFileOffByDefault(t *testing.T) {
	m := New(t.TempDir())
	m.logf("x")
	if _, err := os.Stat(m.LogPath()); !os.IsNotExist(err) {
		t.Fatalf("log file written while off: %v", err)
	}
	if got := m.ReadLog(5); len(got) != 1 || got[0].Text != "x" {
		t.Fatalf("ReadLog from memory = %+v", got)
	}
}

// The log viewer reads both formats back, also across a change of format.
func TestLogWrittenToFile(t *testing.T) {
	m := New(t.TempDir())
	defer m.SetLogFormat(logfile.Off)
	m.SetLogFormat(logfile.Standard)
	m.logf("[tunnel] one")
	m.SetLogFormat(logfile.JSON)
	testlog.WaitCompressed(t, m.LogPath())
	m.logf("two\nlines")
	got := m.ReadLog(10)
	if len(got) != 2 || got[0].Text != "[tunnel] one" || got[1].Text != "two\nlines" || got[1].Time.IsZero() {
		t.Fatalf("ReadLog = %+v", got)
	}
	if got := m.ReadLog(1); len(got) != 1 || got[0].Text != "two\nlines" {
		t.Fatalf("ReadLog(1) = %+v", got)
	}
}
