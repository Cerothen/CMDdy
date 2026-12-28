package logfile

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/testlog"
)

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOffByDefault(t *testing.T) {
	w := New(filepath.Join(t.TempDir(), "x", "a.log"))
	w.Event(time.Now(), "info", "", "nope")
	w.Line("nope")
	if _, err := os.Stat(w.Path); !os.IsNotExist(err) {
		t.Fatalf("file written while off: %v", err)
	}
	var none *Writer
	none.Event(time.Now(), "info", "", "nil is off")
}

func TestFormats(t *testing.T) {
	w := New(filepath.Join(t.TempDir(), "x", "a.log"))
	defer w.SetFormat(Off)
	w.SetFormat(Standard)
	w.Event(time.Now(), "warn", "tls", "one\ntwo\x1b[31m")
	if s := read(t, w.Path); !strings.HasSuffix(s, " WARN tls: one two [31m\n") {
		t.Fatalf("standard %q", s)
	}
	if fi, _ := os.Stat(w.Path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(w.Path)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Fatalf("folder mode %v", fi.Mode().Perm())
	}
	// Another format starts a new file.
	w.SetFormat(JSON)
	testlog.WaitCompressed(t, w.Path)
	raw := `{"level":"info","msg":"as is"}`
	w.Line(raw)
	w.Event(time.Now(), "info", "", "made")
	lines := strings.Split(strings.TrimSpace(read(t, w.Path)), "\n")
	if len(lines) != 2 || lines[0] != raw || !json.Valid([]byte(lines[1])) {
		t.Fatalf("json %q", lines)
	}
	if got := w.Tail(10); len(got) != 3 || got[2].Text != "made" || !strings.Contains(got[0].Text, "one two") {
		t.Fatalf("tail %+v", got)
	}
}

// A file that reaches the limit is rotated and compressed, and Tail still reads it.
func TestRotateAndCompress(t *testing.T) {
	w := New(filepath.Join(t.TempDir(), "a.log"))
	defer w.SetFormat(Off)
	w.SetFormat(Standard)
	w.out.MaxSize = 1
	w.Event(time.Now(), "info", "", "old")
	w.Line(strings.Repeat("x", 1<<20-200))
	w.Event(time.Now(), "info", "", strings.Repeat("y", 200))
	w.Event(time.Now(), "info", "", "new")
	deadline := time.Now().Add(10 * time.Second)
	for {
		b := w.backups()
		if len(b) == 1 && strings.HasSuffix(b[0], ".log.gz") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not compressed: %v", b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := w.Tail(10)
	if len(got) != 3 || got[0].Text != "old" || got[2].Text != "new" {
		t.Fatalf("tail has %d entries", len(got))
	}
}

func TestApp(t *testing.T) {
	line := []byte("2026/12/28 13:00:00 WARNING: careful\n")
	var con bytes.Buffer
	a := NewApp(t.TempDir(), &con)
	defer a.File.SetFormat(Off)
	a.Apply("")
	_, _ = a.Write(line)
	if a.File.Enabled() || con.String() != string(line) {
		t.Fatalf("default: console %q", con.String())
	}
	a.Apply(JSON)
	_, _ = a.Write(line)
	if s := read(t, a.File.Path); !strings.Contains(s, `"level":"warn"`) || !strings.Contains(s, `"msg":"WARNING: careful"`) {
		t.Fatalf("file %q", s)
	}
	if con.String() != string(line)+string(line) {
		t.Fatal("the console stopped")
	}
	// central_logs: the file replaces the console and can't be off.
	con.Reset()
	a.Centralize()
	a.Apply(Off)
	testlog.WaitCompressed(t, a.File.Path)
	_, _ = a.Write(line)
	if con.Len() != 0 || a.File.Format() != Standard || !strings.HasSuffix(read(t, a.File.Path), " WARN WARNING: careful\n") {
		t.Fatalf("central: console %q, format %s", con.String(), a.File.Format())
	}
	// No console (Windows service): on by default, off when chosen.
	s := NewApp(t.TempDir(), nil)
	defer s.File.SetFormat(Off)
	if !s.File.Enabled() || s.Effective("") != Standard || s.Effective(Off) != Off {
		t.Fatal("service defaults")
	}
	var none *App
	if none.Effective("") != Off || none.Effective(JSON) != JSON {
		t.Fatal("nil app")
	}
}

// A rotated file that is compressed and removed between listing and reading is still read.
func TestReadEntriesFallsBackToCompressed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x-2026.log")
	f, err := os.Create(path + ".gz")
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	_, _ = z.Write([]byte(StandardLine(time.Now(), "info", "", "one") + "\n"))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := readEntries(path, 5); len(got) != 1 || got[0].Text != "one" {
		t.Fatalf("readEntries = %+v", got)
	}
}
