// Package logfile appends log lines to a size-capped file in the data folder: the file is
// renamed to <name>.1 when it passes Max bytes, so at most two files are kept.
package logfile

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Max is the size at which a log file is rotated.
const Max = 5 << 20

// Writer appends lines to Path while enabled. The zero value is off.
type Writer struct {
	Path string
	on   atomic.Bool
	mu   sync.Mutex
}

// New returns a Writer for path, off until SetEnabled(true).
func New(path string) *Writer { return &Writer{Path: path} }

// SetEnabled turns writing on or off.
func (w *Writer) SetEnabled(on bool) {
	if w != nil {
		w.on.Store(on)
	}
}

// Enabled reports whether lines are written.
func (w *Writer) Enabled() bool { return w != nil && w.on.Load() }

// Write appends "<RFC3339 time> <text>" (newlines in text become spaces). Errors are
// ignored: the in-memory log still has the line.
func (w *Writer) Write(t time.Time, text string) {
	if !w.Enabled() || w.Path == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(w.Path), 0o700); err != nil {
		return
	}
	if fi, err := os.Stat(w.Path); err == nil && fi.Size() > Max {
		_ = os.Rename(w.Path, w.Path+".1")
	}
	f, err := os.OpenFile(w.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	text = strings.NewReplacer("\r", " ", "\n", " ").Replace(text)
	_, _ = f.WriteString(t.UTC().Format(time.RFC3339Nano) + " " + text + "\n")
	_ = f.Close()
}
