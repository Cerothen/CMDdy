package tunnel

import (
	"os"
	"runtime"
	"testing"

	"github.com/Cerothen/CMDdy/internal/logfile"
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

func TestLogWrittenToFile(t *testing.T) {
	m := New(t.TempDir())
	m.SetFileLog(true)
	m.logf("[tunnel] one")
	m.logf("two\nlines")
	got := m.ReadLog(10)
	if len(got) != 2 || got[0].Text != "[tunnel] one" || got[1].Text != "two lines" {
		t.Fatalf("ReadLog = %+v", got)
	}
	if got := m.ReadLog(1); len(got) != 1 || got[0].Text != "two lines" {
		t.Fatalf("ReadLog(1) = %+v", got)
	}
	fi, err := os.Stat(m.LogPath())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
}

func TestLogFileRotates(t *testing.T) {
	m := New(t.TempDir())
	m.SetFileLog(true)
	m.logf("old")
	if err := os.Truncate(m.LogPath(), logfile.Max+1); err != nil {
		t.Fatal(err)
	}
	m.logf("new")
	if _, err := os.Stat(m.LogPath() + ".1"); err != nil {
		t.Fatal("no rotated file:", err)
	}
	got := m.ReadLog(5)
	if len(got) == 0 || got[len(got)-1].Text != "new" {
		t.Fatalf("ReadLog = %+v", got)
	}
}
