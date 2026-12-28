// Package logfile writes log streams to files under <data>/logs. Each stream is off,
// readable text (standard) or JSON lines. Files are rotated by size; rotated files are
// compressed and removed after a while.
package logfile

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

// Formats of a log stream.
const (
	Off      = "off"
	Standard = "standard"
	JSON     = "json"
)

// Rotation of every log file.
const (
	MaxSizeMB  = 20 // a file is rotated before it passes this size
	MaxBackups = 5  // rotated files kept
	MaxAgeDays = 30 // rotated files older than this are deleted
)

// ValidFormat reports whether f is one of the formats.
func ValidFormat(f string) bool { return f == Off || f == Standard || f == JSON }

// CaddyPath, AccessPath, CMDdyPath and TunnelPath are the log files of a data folder.
func CaddyPath(dataDir string) string  { return filepath.Join(dataDir, "logs", "caddy", "caddy.log") }
func AccessPath(dataDir string) string { return filepath.Join(dataDir, "logs", "caddy", "access.log") }
func CMDdyPath(dataDir string) string  { return filepath.Join(dataDir, "logs", "cmddy", "cmddy.log") }
func TunnelPath(dataDir string) string { return filepath.Join(dataDir, "logs", "cmddy", "tunnel.log") }

// Writer appends lines to Path while its format isn't off. A nil Writer is off.
type Writer struct {
	Path   string
	format atomic.Value // string
	mu     sync.Mutex
	out    *lumberjack.Logger
}

// New returns a Writer for path, off until SetFormat.
func New(path string) *Writer {
	return &Writer{Path: path, out: &lumberjack.Logger{Filename: path, MaxSize: MaxSizeMB, MaxBackups: MaxBackups, MaxAge: MaxAgeDays, Compress: true}}
}

// Format is the current format.
func (w *Writer) Format() string {
	if w == nil {
		return Off
	}
	if f, ok := w.format.Load().(string); ok {
		return f
	}
	return Off
}

// Enabled reports whether lines are written.
func (w *Writer) Enabled() bool { return w.Format() != Off }

// SetFormat changes the format (anything unknown is off). A file that holds the other
// format is rotated first, so one file never mixes the two.
func (w *Writer) SetFormat(f string) {
	if !ValidFormat(f) {
		f = Off
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if f == w.Format() {
		return
	}
	w.format.Store(f)
	if f == Off {
		_ = w.out.Close()
		return
	}
	if cur := fileFormat(w.Path); cur != "" && cur != f {
		_ = w.out.Rotate()
	}
}

// fileFormat tells a file's format from its first byte ("" when missing or empty).
func fileFormat(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 1)
	if _, err := f.Read(b); err != nil {
		return ""
	}
	if b[0] == '{' {
		return JSON
	}
	return Standard
}

// Line writes text as one line, unchanged except that line breaks become spaces.
// Errors are ignored: the in-memory log still has the line.
func (w *Writer) Line(text string) {
	if !w.Enabled() {
		return
	}
	text = strings.NewReplacer("\r", " ", "\n", " ").Replace(text)
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.Enabled() {
		return
	}
	// The folder is made here because lumberjack would let other accounts list it.
	if err := os.MkdirAll(filepath.Dir(w.Path), 0o700); err != nil {
		return
	}
	_, _ = w.out.Write([]byte(text + "\n"))
}

// event is the JSON form of a message that isn't JSON itself.
type event struct {
	Level  string    `json:"level"`
	Time   time.Time `json:"ts"`
	Logger string    `json:"logger,omitempty"`
	Msg    string    `json:"msg"`
}

// Event writes a plain message in the Writer's format.
func (w *Writer) Event(t time.Time, level, logger, msg string) {
	switch w.Format() {
	case Standard:
		w.Line(StandardLine(t, level, logger, msg))
	case JSON:
		if b, err := json.Marshal(event{level, t.UTC(), logger, strings.TrimSpace(msg)}); err == nil {
			w.Line(string(b))
		}
	}
}

// StandardLine is the readable form: time, level, logger and message.
func StandardLine(t time.Time, level, logger, msg string) string {
	s := t.UTC().Format(time.RFC3339Nano) + " " + strings.ToUpper(level) + " "
	if logger != "" {
		s += logger + ": "
	}
	return s + Clean(strings.TrimSpace(msg))
}

// Clean replaces control characters, which could forge lines or steer a terminal.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// Entry is a line read back from a log file.
type Entry struct {
	Time time.Time
	Text string
}

// parseEntry reads a line written by Event with an empty logger.
func parseEntry(line string) (Entry, bool) {
	if strings.HasPrefix(line, "{") {
		var e event
		if json.Unmarshal([]byte(line), &e) != nil {
			return Entry{}, false
		}
		return Entry{e.Time, e.Msg}, true
	}
	p := strings.SplitN(line, " ", 3)
	if len(p) != 3 {
		return Entry{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, p[0])
	return Entry{t, p[2]}, err == nil
}

// Tail returns up to the last n events, oldest first, reading rotated files when the
// current one has too few.
func (w *Writer) Tail(n int) []Entry {
	var out []Entry
	for _, p := range append([]string{w.Path}, w.backups()...) {
		if len(out) >= n {
			break
		}
		out = append(readEntries(p, n), out...)
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

// backups lists the rotated files, newest first (their names hold the time).
func (w *Writer) backups() []string {
	ext := filepath.Ext(w.Path)
	plain, _ := filepath.Glob(strings.TrimSuffix(w.Path, ext) + "-*" + ext)
	have := map[string]bool{}
	for _, p := range plain {
		have[p] = true
	}
	packed, _ := filepath.Glob(strings.TrimSuffix(w.Path, ext) + "-*" + ext + ".gz")
	for _, p := range packed {
		if !have[strings.TrimSuffix(p, ".gz")] { // still being compressed
			plain = append(plain, p)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(plain)))
	return plain
}

func readEntries(path string, n int) []Entry {
	f, err := os.Open(path)
	if err != nil && !strings.HasSuffix(path, ".gz") {
		// A rotated file may have been compressed and removed since it was listed.
		path += ".gz"
		f, err = os.Open(path)
	}
	if err != nil {
		return nil
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return nil
		}
		defer z.Close()
		r = z
	}
	var out []Entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if e, ok := parseEntry(sc.Text()); ok {
			out = append(out, e)
			if len(out) > 2*n {
				out = append(out[:0], out[len(out)-n:]...)
			}
		}
	}
	return out
}
