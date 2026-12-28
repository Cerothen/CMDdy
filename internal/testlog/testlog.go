// Package testlog helps tests that rotate log files.
package testlog

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// WaitCompressed waits until the rotated files of the log at path are compressed. That
// happens in the background: a file made while the test's folder is being removed fails
// the test, and on Windows a rotated file that is open for reading can't be compressed.
// Call it after a rotation, before reading the log back.
func WaitCompressed(t testing.TB, path string) {
	t.Helper()
	ext := filepath.Ext(path)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if left, _ := filepath.Glob(strings.TrimSuffix(path, ext) + "-*" + ext); len(left) == 0 {
			return
		}
	}
	t.Fatalf("rotated files of %s were not compressed", path)
}
