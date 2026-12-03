// Package testcaddy finds the Caddy binaries the tests run against: the prebuilt ones
// in test/caddy (made by test/caddy/build.sh, in CI by the prepare-caddy job) unless an
// environment variable names another.
package testcaddy

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Stock is plain Caddy without plugins; Full has every plugin in test/caddy/plugins.txt.
const (
	Stock = "caddy-stock"
	Full  = "caddy-full"
)

// Path returns the binary for kind (Stock or Full): the first set environment variable
// in envs, else test/caddy/<kind> in this repository, else "".
func Path(kind string, envs ...string) string {
	for _, e := range envs {
		if v := os.Getenv(e); v != "" {
			return v
		}
	}
	if runtime.GOOS == "windows" {
		kind += ".exe"
	}
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			p := filepath.Join(dir, "test", "caddy", kind)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// Require returns Path(kind, envs...). When there is none it skips the test, or fails it
// when CMDDY_TEST_CADDY_REQUIRED is set (as in CI).
func Require(t testing.TB, kind string, envs ...string) string {
	t.Helper()
	p := Path(kind, envs...)
	if p == "" {
		if os.Getenv("CMDDY_TEST_CADDY_REQUIRED") != "" { // CI: a missing binary is an error, not a skip
			t.Fatalf("no %s in test/caddy and none of %v set", kind, envs)
		}
		t.Skipf("no %s: run test/caddy/build.sh or set %v", kind, envs)
	}
	return p
}
