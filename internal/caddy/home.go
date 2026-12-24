package caddy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Caddy keeps everything it writes inside <data>/caddy:
//
//	<data>/caddy            working directory of the Caddy process
//	<data>/caddy/data       XDG_DATA_HOME  -> Caddy's AppDataDir is <data>/caddy/data/caddy
//	<data>/caddy/config     XDG_CONFIG_HOME (autosave.json)
//
// Caddy resolves its data/config folders from XDG_DATA_HOME / XDG_CONFIG_HOME on every
// OS (including Windows) before falling back to AppData or ~/.local/share.

// HomeDir is the Caddy working directory inside the data directory.
func HomeDir(dataDir string) string { return filepath.Join(dataDir, "caddy") }

// StorageDir is Caddy's certificate storage inside the data directory.
func StorageDir(dataDir string) string { return filepath.Join(HomeDir(dataDir), "data", "caddy") }

// Env returns the environment for every Caddy process (run, validate, adapt, list-modules).
func Env(dataDir string) []string {
	home := HomeDir(dataDir)
	var env []string
	for _, kv := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if k == "XDG_DATA_HOME" || k == "XDG_CONFIG_HOME" {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"XDG_DATA_HOME="+filepath.Join(home, "data"),
		"XDG_CONFIG_HOME="+filepath.Join(home, "config"),
	)
}

// EnsureHome creates the Caddy folders.
func EnsureHome(dataDir string) error {
	if st, err := os.Stat(HomeDir(dataDir)); err == nil && !st.IsDir() {
		return fmt.Errorf("%s is a file, but CMDdy needs a folder there for Caddy's certificates and working files: move the file somewhere else and restart CMDdy", HomeDir(dataDir))
	}
	for _, d := range []string{HomeDir(dataDir), filepath.Join(HomeDir(dataDir), "data"), filepath.Join(HomeDir(dataDir), "config"), StorageDir(dataDir)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// LegacyStorageDir is where Caddy kept its data before it was moved into the data
// directory (Caddy's default for this user and OS).
func LegacyStorageDir() string {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "caddy")
	}
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("AppData"); d != "" {
			return filepath.Join(d, "Caddy")
		}
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Caddy")
	}
	return filepath.Join(home, ".local", "share", "caddy")
}

func fileExistsDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// MigrateLegacyStorage copies certificates, the local CA and ACME accounts from Caddy's
// old default folder into the data directory the first time, so nothing is re-issued and
// devices that trust the local CA keep trusting it. The old folder is left untouched.
// It returns the folder copied from, or "" when there was nothing to do.
func MigrateLegacyStorage(dataDir string) (string, error) {
	dst := StorageDir(dataDir)
	marker := filepath.Join(dst, ".migrated")
	if _, err := os.Stat(marker); err == nil {
		return "", nil
	}
	src := LegacyStorageDir()
	if filepath.Clean(src) == filepath.Clean(dst) || !fileExistsDir(src) {
		return "", nil
	}
	copied := false
	for _, sub := range []string{"certificates", "pki", "acme"} {
		from := filepath.Join(src, sub)
		to := filepath.Join(dst, sub)
		if !fileExistsDir(from) || fileExistsDir(to) {
			continue
		}
		if err := copyTree(from, to); err != nil {
			return src, err
		}
		copied = true
	}
	_ = os.MkdirAll(dst, 0o755)
	_ = os.WriteFile(marker, []byte("copied from "+src+"\n"), 0o644)
	if !copied {
		return "", nil
	}
	return src, nil
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if strings.HasSuffix(info.Name(), ".lock") || !info.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			return errors.Join(err, out.Close())
		}
		return out.Close()
	})
}
