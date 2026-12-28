// Package testlog helps tests that rotate log files.
package testlog

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// WaitCompressed waits at the end of the test until the rotated files of the log at path
// are compressed. That happens in the background, and a file made while the test's
// folder is being removed fails the test. Call it after t.TempDir.
func WaitCompressed(t testing.TB, path string) {
	t.Cleanup(func() {
		ext := filepath.Ext(path)
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if left, _ := filepath.Glob(strings.TrimSuffix(path, ext) + "-*" + ext); len(left) == 0 {
				return
			}
		}
		t.Errorf("rotated files of %s were not compressed", path)
	})
}
