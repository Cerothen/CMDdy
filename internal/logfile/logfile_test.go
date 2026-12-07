package logfile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOffByDefault(t *testing.T) {
	w := New(filepath.Join(t.TempDir(), "x", "a.log"))
	w.Write(time.Now(), "nope")
	if _, err := os.Stat(w.Path); !os.IsNotExist(err) {
		t.Fatalf("file written while off: %v", err)
	}
}

func TestWriteAndRotate(t *testing.T) {
	w := New(filepath.Join(t.TempDir(), "x", "a.log"))
	w.SetEnabled(true)
	w.Write(time.Now(), "one\ntwo")
	b, err := os.ReadFile(w.Path)
	if err != nil || !strings.HasSuffix(string(b), " one two\n") {
		t.Fatalf("content %q %v", b, err)
	}
	if fi, _ := os.Stat(w.Path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if err := os.Truncate(w.Path, Max+1); err != nil {
		t.Fatal(err)
	}
	w.Write(time.Now(), "new")
	if _, err := os.Stat(w.Path + ".1"); err != nil {
		t.Fatal("not rotated:", err)
	}
	if b, _ := os.ReadFile(w.Path); !strings.HasSuffix(string(b), " new\n") || len(b) > 100 {
		t.Fatalf("after rotate %q", b)
	}
}
