package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readPkg(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Every package that ships the update helper creates its spool (root-owned, writable by
// the cmddy group) and status folder, and starts the helper; the service may write only
// the spool and keeps NoNewPrivileges.
func TestUpdateHelperPackaging(t *testing.T) {
	spool := "install -d -o root -g cmddy -m 0770 /var/spool/cmddy-update"
	for _, c := range []struct {
		file string
		want []string
	}{
		{"debian/postinst", []string{spool, "/var/lib/cmddy-update", "enable --now cmddy-update.path"}},
		{"linux/setup.sh", []string{spool, "/var/lib/cmddy-update"}},
		{"linux/scripts/rpm-postinstall.sh", []string{"enable --now cmddy-update.path"}},
		{"linux/scripts/arch-postinstall.sh", []string{"enable --now cmddy-update.path"}},
		{"linux/scripts/arch-postupgrade.sh", []string{"enable --now cmddy-update.path"}},
		{"debian/prerm", []string{"cmddy-update.path"}},
		{"linux/scripts/rpm-preremove.sh", []string{"cmddy-update.path"}},
		{"linux/scripts/arch-preremove.sh", []string{"cmddy-update.path"}},
		{"linux/cmddy-update.path", []string{"PathExists=/var/spool/cmddy-update/request", "Unit=cmddy-update.service"}},
		{"linux/cmddy-update.service", []string{"Type=oneshot", "ExecStart=/usr/bin/cmddy --apply-update-request"}},
		{"linux/nfpm.yaml", []string{"/usr/lib/systemd/system/cmddy-update.path", "/usr/lib/systemd/system/cmddy-update.service"}},
		{"opnsense/post-install", []string{spool, "/var/db/cmddy-update"}},
		{"opnsense/cron-cmddy-update", []string{"root /usr/local/bin/cmddy --apply-update-request"}},
	} {
		s := readPkg(t, c.file)
		for _, w := range c.want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: missing %q", c.file, w)
			}
		}
	}
	for _, f := range []string{"debian/cmddy.service", "linux/cmddy.service"} {
		s := readPkg(t, f)
		if !strings.Contains(s, "NoNewPrivileges=true") || !strings.Contains(s, "ReadWritePaths=-/var/spool/cmddy-update") {
			t.Errorf("%s: must keep NoNewPrivileges and allow writing only the spool", f)
		}
	}
	// The Alpine (OpenRC) package has no helper, so it must not create the spool.
	if s := readPkg(t, "linux/setup.sh"); strings.Index(s, spool) < strings.Index(s, `if [ "$1" = systemd ]`) {
		t.Error("setup.sh must create the spool only for systemd packages")
	}
	if u := string(debUnit([]byte(readPkg(t, "linux/cmddy-update.service")))); !strings.Contains(u, "ExecStart=/bin/cmddy ") {
		t.Error("the .deb helper unit must run /bin/cmddy")
	}
}
