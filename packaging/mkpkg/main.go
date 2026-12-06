// Command mkpkg builds the CMDdy Debian package (.deb) and the OPNsense / FreeBSD
// package (.pkg) from a built binary, in pure Go, so it runs on any build machine
// (no dpkg-deb, fakeroot or FreeBSD needed). Files are owned by root in both.
//
//	go run ./packaging/mkpkg deb     -bin dist/cmddy-linux-amd64   -arch amd64 -version 2026.11.30 -out dist/cmddy_2026.11.30_amd64.deb
//	go run ./packaging/mkpkg opnsense -bin dist/cmddy-freebsd-amd64 -version 2026.11.30 -out dist/cmddy-2026.11.30.pkg
//
// Run it from the source folder (it reads packaging/debian and packaging/opnsense).
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type file struct {
	path string // absolute install path, e.g. /bin/cmddy
	mode int64
	data []byte
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mkpkg deb|opnsense -bin <binary> -version <v> -out <file> [-arch amd64|arm64]")
		os.Exit(2)
	}
	kind := os.Args[1]
	fs := flag.NewFlagSet(kind, flag.ExitOnError)
	bin := fs.String("bin", "", "built cmddy binary")
	version := fs.String("version", "", "package version")
	out := fs.String("out", "", "output file")
	arch := fs.String("arch", "amd64", "CPU architecture (deb: amd64 or arm64)")
	freebsd := fs.Int("freebsd", 15, "opnsense: FreeBSD major version of the target OPNsense base (pkg ABI)")
	_ = fs.Parse(os.Args[2:])
	if *bin == "" || *version == "" || *out == "" {
		fs.Usage()
		os.Exit(2)
	}
	var err error
	switch kind {
	case "deb":
		err = buildDeb(*bin, *version, *arch, *out)
	case "opnsense":
		err = buildOPNsense(*bin, *version, *out, *freebsd)
	default:
		err = fmt.Errorf("unknown package kind %q", kind)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkpkg:", err)
		os.Exit(1)
	}
	fmt.Println("wrote", *out)
}

func mustRead(p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkpkg:", err)
		os.Exit(1)
	}
	return b
}

// mtime is SOURCE_DATE_EPOCH when set (reproducible builds), else now.
func mtime() time.Time {
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		var n int64
		if _, err := fmt.Sscan(s, &n); err == nil {
			return time.Unix(n, 0).UTC()
		}
	}
	return time.Now().UTC().Truncate(time.Second)
}

// tarGz writes files (and their parent directories when dirPrefix is set) as a gzip tar.
// prefix is put before each absolute path ("." for .deb, "" for FreeBSD pkg).
func tarGz(files []file, prefix string, withDirs bool, uname, gname string) ([]byte, error) {
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	tw := tar.NewWriter(gz)
	t := mtime()
	seen := map[string]bool{}
	writeDir := func(d string) error {
		hdr := &tar.Header{Typeflag: tar.TypeDir, Name: prefix + d, Mode: 0o755, ModTime: t, Uname: uname, Gname: gname, Format: tar.FormatGNU}
		return tw.WriteHeader(hdr)
	}
	if withDirs {
		if err := writeDir("/"); err != nil {
			return nil, err
		}
	}
	for _, f := range files {
		if withDirs {
			var parents []string
			for d := path.Dir(f.path); d != "/" && !seen[d]; d = path.Dir(d) {
				parents = append([]string{d}, parents...)
			}
			for _, d := range parents {
				seen[d] = true
				if err := writeDir(d + "/"); err != nil {
					return nil, err
				}
			}
		}
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: prefix + f.path, Mode: f.mode, Size: int64(len(f.data)), ModTime: t, Uname: uname, Gname: gname, Format: tar.FormatGNU}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ---------- Debian ----------

func buildDeb(bin, version, arch, out string) error {
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("deb arch must be amd64 or arm64")
	}
	doc := "/usr/share/doc/cmddy/"
	copyright := "CMDdy\n\n" + string(mustRead("LICENSE")) + "\n\n" + string(mustRead("NOTICE")) +
		"\n\nThird-party software: see /usr/share/doc/cmddy/THIRD_PARTY_LICENSES.md\n"
	files := []file{
		{"/bin/cmddy", 0o755, mustRead(bin)},
		{"/lib/systemd/system/cmddy.service", 0o644, mustRead("packaging/debian/cmddy.service")},
		{"/lib/systemd/system/cmddy-update.path", 0o644, mustRead("packaging/linux/cmddy-update.path")},
		{"/lib/systemd/system/cmddy-update.service", 0o644, debUnit(mustRead("packaging/linux/cmddy-update.service"))},
		{doc + "README.Debian", 0o644, mustRead("packaging/debian/README.Debian")},
		{doc + "copyright", 0o644, []byte(copyright)},
		{doc + "config.yaml.example", 0o644, mustRead("config.yaml.example")},
		{doc + "THIRD_PARTY_LICENSES.md", 0o644, mustRead("THIRD_PARTY_LICENSES.md")},
	}
	var size int64
	var sums strings.Builder
	for _, f := range files {
		size += int64(len(f.data))
		s := md5.Sum(f.data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(s[:]), strings.TrimPrefix(f.path, "/"))
	}
	control := fmt.Sprintf(`Package: cmddy
Version: %s
Architecture: %s
Maintainer: CMDdy <noreply@cmddy.invalid>
Installed-Size: %d
Depends: passwd
Recommends: systemd
Suggests: caddy
Section: web
Priority: optional
Description: Caddy web server supervisor and web UI
 CMDdy configures, starts and monitors the Caddy web server from a web
 interface: hosts and routes, certificates, access control, fail2ban-style
 bans, statistics and request history. It runs as the "cmddy" account with
 its config in /etc/cmddy and its data in /var/lib/cmddy.
`, version, arch, (size+1023)/1024)
	ctl := []file{
		{"/control", 0o644, []byte(control)},
		{"/md5sums", 0o644, []byte(sums.String())},
		{"/postinst", 0o755, mustRead("packaging/debian/postinst")},
		{"/prerm", 0o755, mustRead("packaging/debian/prerm")},
		{"/postrm", 0o755, mustRead("packaging/debian/postrm")},
	}
	ctlTar, err := tarGz(ctl, ".", true, "root", "root")
	if err != nil {
		return err
	}
	dataTar, err := tarGz(files, ".", true, "root", "root")
	if err != nil {
		return err
	}
	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	t := mtime().Unix()
	for _, m := range []struct {
		name string
		data []byte
	}{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", ctlTar}, {"data.tar.gz", dataTar}} {
		fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, t, 0, 0, "100644", len(m.data))
		ar.Write(m.data)
		if len(m.data)%2 == 1 {
			ar.WriteByte('\n')
		}
	}
	return os.WriteFile(out, ar.Bytes(), 0o644)
}

// debUnit points a systemd unit at the .deb's /bin/cmddy.
func debUnit(b []byte) []byte {
	return bytes.ReplaceAll(b, []byte("/usr/bin/cmddy"), []byte("/bin/cmddy"))
}

// ---------- OPNsense / FreeBSD ----------

const pkgMessage = `CMDdy is installed and running.

  Web UI:        https://<firewall address>:10440  (the admin password was printed above;
                 config: /usr/local/etc/cmddy/config.yaml)
  Caddy ports:   10080 (HTTP) and 10443 (HTTPS), because OPNsense itself uses 80 and 443.
                 Change them in CMDdy under Global Settings > Caddy.
  Data:          /var/db/cmddy
  Log:           /var/log/cmddy/cmddy.log (or /var/db/cmddy/log/cmddy.log if /var/log is full)
  Service:       service cmddy start|stop|restart|status
                 (or configctl cmddy start|stop|restart|status)
  Monitoring:    enable Services > Monit; the cmddy check restarts it if it stops.

To serve sites from the internet, allow TCP 10440 only from your LAN, and add
Firewall > NAT > Port Forward rules from WAN 80 and 443 to 127.0.0.1 ports 10080 and
10443 (or move the OPNsense web GUI off 443 first). Firewall rules are not changed by
this package.
`

func buildOPNsense(bin, version, out string, freebsd int) error {
	doc := "/usr/local/share/doc/cmddy/"
	files := []file{
		{"/usr/local/bin/cmddy", 0o755, mustRead(bin)},
		{"/usr/local/etc/rc.d/cmddy", 0o755, mustRead("packaging/opnsense/rc.d-cmddy")},
		{"/usr/local/etc/cron.d/cmddy-update", 0o644, mustRead("packaging/opnsense/cron-cmddy-update")},
		{"/usr/local/etc/rc.syshook.d/start/90-cmddy", 0o755, mustRead("packaging/opnsense/syshook-start")},
		{"/usr/local/etc/monit.opnsense.d/cmddy.conf", 0o600, mustRead("packaging/opnsense/monit-cmddy.conf")},
		{"/usr/local/opnsense/service/conf/actions.d/actions_cmddy.conf", 0o644, mustRead("packaging/opnsense/actions_cmddy.conf")},
		{"/usr/local/etc/cmddy/config.yaml.sample", 0o644, mustRead("config.yaml.example")},
		{doc + "README-opnsense.md", 0o644, mustRead("packaging/opnsense/README-opnsense.md")},
		{doc + "LICENSE", 0o644, mustRead("LICENSE")},
		{doc + "NOTICE", 0o644, mustRead("NOTICE")},
		{doc + "THIRD_PARTY_LICENSES.md", 0o644, mustRead("THIRD_PARTY_LICENSES.md")},
	}
	// The OPNsense GUI plugin (Services > CMDdy page, service registration, ACL), laid
	// out under packaging/opnsense/gui as installed.
	gui := "packaging/opnsense/gui"
	if err := filepath.WalkDir(gui, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(gui, p)
		files = append(files, file{"/" + filepath.ToSlash(rel), 0o644, mustRead(p)})
		return nil
	}); err != nil {
		return err
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].path < files[j].path })
	var flat int64
	sums := map[string]string{}
	for _, f := range files {
		flat += int64(len(f.data))
		s := sha256.Sum256(f.data)
		sums[f.path] = "1$" + hex.EncodeToString(s[:])
	}
	compact := map[string]interface{}{
		"name":         "cmddy",
		"origin":       "www/cmddy",
		"version":      version,
		"comment":      "Caddy web server supervisor and web UI",
		"maintainer":   "noreply@cmddy.invalid",
		"www":          "https://caddyserver.com/",
		"abi":          fmt.Sprintf("FreeBSD:%d:amd64", freebsd),
		"arch":         fmt.Sprintf("freebsd:%d:x86:64", freebsd),
		"prefix":       "/usr/local",
		"flatsize":     flat,
		"licenselogic": "single",
		"licenses":     []string{"APACHE20"},
		"desc":         "CMDdy configures, starts and monitors the Caddy web server from a web interface.\nOn OPNsense, Caddy listens on ports 10080 and 10443 so the firewall keeps 80 and 443.",
		"categories":   []string{"www"},
		"deps":         map[string]interface{}{},
	}
	full := map[string]interface{}{}
	for k, v := range compact {
		full[k] = v
	}
	full["files"] = sums
	full["scripts"] = map[string]string{
		"post-install":   string(mustRead("packaging/opnsense/post-install")),
		"pre-deinstall":  string(mustRead("packaging/opnsense/pre-deinstall")),
		"post-deinstall": string(mustRead("packaging/opnsense/post-deinstall")),
	}
	full["messages"] = []map[string]string{{"message": pkgMessage, "type": "install"}}
	cj, _ := json.Marshal(compact)
	fj, _ := json.Marshal(full)
	entries := append([]file{{"+COMPACT_MANIFEST", 0o644, cj}, {"+MANIFEST", 0o644, fj}}, files...)
	// pkg archives hold the manifests first and absolute file paths, no directory entries.
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	tw := tar.NewWriter(gz)
	t := mtime()
	for _, f := range entries {
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: f.path, Mode: f.mode, Size: int64(len(f.data)), ModTime: t, Uname: "root", Gname: "wheel", Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(f.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0o644)
}
