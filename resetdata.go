package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// wipeDataDir deletes everything in dataDir except the files in keep (and the folders
// that lead to them), then the extra files (databases and keys kept outside dataDir,
// with their -wal and -shm files). Errors are collected; it keeps going.
func wipeDataDir(dataDir string, keep, extra []string) error {
	keepSet := map[string]bool{}
	for _, k := range keep {
		if k != "" {
			if abs, err := filepath.Abs(k); err == nil {
				keepSet[filepath.Clean(abs)] = true
			}
		}
	}
	// holdsKept reports whether p is a kept file or a folder containing one.
	holdsKept := func(p string) bool {
		for k := range keepSet {
			if k == p || strings.HasPrefix(k, p+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}
	var errs []error
	var wipe func(dir string)
	wipe = func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				errs = append(errs, err)
			}
			return
		}
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			if holdsKept(p) {
				if e.IsDir() && !keepSet[p] {
					wipe(p)
				}
				continue
			}
			if err := os.RemoveAll(p); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if abs, err := filepath.Abs(dataDir); err == nil && dataDir != "" {
		wipe(filepath.Clean(abs))
	}
	for _, f := range extra {
		if f == "" {
			continue
		}
		for _, p := range []string{f, f + "-wal", f + "-shm"} {
			if abs, err := filepath.Abs(p); err == nil && holdsKept(filepath.Clean(abs)) {
				continue
			}
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
