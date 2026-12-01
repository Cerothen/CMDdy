package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readOPN(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "opnsense", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The OPNsense web UI port (10440) must agree everywhere the package states it.
func TestOPNsenseUIPort(t *testing.T) {
	for _, c := range []struct{ file, want string }{
		{"post-install", "--listen :10440"},
		{"monit-cmddy.conf", "port 10440"},
		{"gui/usr/local/opnsense/mvc/app/models/OPNsense/CMDdy/Settings.php", "return 10440;"},
		{"README-opnsense.md", ":10440"},
	} {
		if s := readOPN(t, c.file); !strings.Contains(s, c.want) {
			t.Errorf("%s: missing %q", c.file, c.want)
		}
	}
	if !strings.Contains(pkgMessage, ":10440") || strings.Contains(pkgMessage, "8443") {
		t.Error("pkg message must name port 10440, not 8443")
	}
}

// Install must create every directory the service uses and must not depend on /var/log.
func TestOPNsenseDirectories(t *testing.T) {
	pi := readOPN(t, "post-install")
	for _, d := range []string{"/var/db/cmddy /var/db/cmddy/home", "/var/db/cmddy/log", "/usr/local/etc/cmddy", "/etc/rc.conf.d", "/var/log/cmddy"} {
		if !strings.Contains(pi, d) {
			t.Errorf("post-install does not create %s", d)
		}
	}
	rc := readOPN(t, "rc.d-cmddy")
	if strings.Contains(rc, `logfile="/var/log/`) {
		t.Error("rc script must not hard-code its log under /var/log")
	}
	for _, want := range []string{"${cmddy_datadir}/log", "-S -T ${name}"} {
		if !strings.Contains(rc, want) {
			t.Errorf("rc script: missing log fallback %q", want)
		}
	}
}
