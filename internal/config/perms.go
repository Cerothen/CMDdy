package config

import (
	"os"
	"path/filepath"
	"runtime"
)

// HardenPermissions keeps the files that hold secrets (the database with its
// users and sessions, config.yaml with the admin hash, the Caddyfile with DNS
// tokens and API keys, basic-auth files) readable by this account only. Caddy
// runs as the same account, so it still reads them. Windows uses ACLs instead
// of mode bits, so nothing is changed there.
func HardenPermissions(dataDir, cfgPath, dbPath string, more ...string) {
	if runtime.GOOS == "windows" {
		return
	}
	tighten := func(p string, mode os.FileMode) {
		if p == "" {
			return
		}
		if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink == 0 && st.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(p, mode)
		}
	}
	tighten(dataDir, 0o700)
	tighten(cfgPath, 0o600)
	for _, db := range append([]string{dbPath}, more...) {
		if db == "" {
			continue
		}
		for _, p := range []string{db, db + "-wal", db + "-shm"} {
			tighten(p, 0o600)
		}
	}
	for _, name := range []string{"Caddyfile", ".Caddyfile.applied"} {
		tighten(filepath.Join(dataDir, name), 0o600)
	}
	if m, _ := filepath.Glob(filepath.Join(dataDir, "Caddyfile.*")); len(m) > 0 {
		for _, p := range m {
			tighten(p, 0o600)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(dataDir, "*.basicauth")); len(m) > 0 {
		for _, p := range m {
			tighten(p, 0o600)
		}
	}
	tighten(filepath.Join(dataDir, "history"), 0o700)
	if m, _ := filepath.Glob(filepath.Join(dataDir, "history", "*")); len(m) > 0 {
		for _, p := range m {
			tighten(p, 0o700)
			for _, f := range []string{"Caddyfile", "meta.json"} {
				tighten(filepath.Join(p, f), 0o600)
			}
		}
	}
}
