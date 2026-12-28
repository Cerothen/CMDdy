package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// passwordAlphabet leaves out look-alike characters (0/O, 1/l/I).
const passwordAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// RandomPassword returns a random password of n characters.
func RandomPassword(n int) (string, error) {
	b := make([]byte, n)
	max := big.NewInt(int64(len(passwordAlphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = passwordAlphabet[v.Int64()]
	}
	return string(b), nil
}

const firstRunTemplate = `# CMDdy configuration, created on first start because no config.yaml was found.
# Lookup priority order:
#   1. --config <path>
#   2. <datadir>/config.yaml
#   3. <executable_directory>/config.yaml
#   4. /etc/cmddy/config.yaml or /usr/local/etc/cmddy/config.yaml (Unix),
#      %%ProgramData%%\cmddy\config.yaml (Windows)

# Superuser credentials. The password was printed once when this file was created. To change it:
#   cmddy --hash-password "new-password"   and paste the hash below.
username: admin
password_hash: "%s"

# Optional custom SQLite database path (defaults to <datadir>/cmddy.db)
db_path: ""

# Optional request history database path (defaults to <datadir>/requests.db).
requests_db_path: ""

# Caddy binary and Admin API URL. If this binary does not exist (and no build is selected
# in Settings), CMDdy only shows the Build Center so you can build one.
caddy_bin: caddy
caddy_admin_api: http://localhost:2019

# Go and xcaddy for the Build Center. Leave as-is to search the data directory, PATH and the
# usual install folders; missing tools are downloaded into <datadir>/build automatically.
go_bin: go
xcaddy_bin: xcaddy

# SSH client for the SSH tunnel (empty = search).
# ssh_bin: /usr/bin/ssh
# plink_bin: C:\Tools\PuTTY\plink.exe

# Default main ports Caddy serves hosts on (Settings > Caddy can change them).
%s
# Keep CMDdy's own log in <datadir>/logs/cmddy with the other logs, instead of the system
# service log (journal, /var/log/cmddy or the container's output). Needs a restart.
# central_logs: true

# Web UI listen address
listen_addr: "%s"

# Serve the web UI over HTTPS with this certificate and key (PEM files; relative paths are
# next to this file). Without them the web UI is plain HTTP: keep it on a trusted network.
# tls_cert_file: ui.crt
# tls_key_file: ui.key
`

// CreateFirstRun writes <dataDir>/config.yaml with user "admin" and a new random
// password, which it returns so it can be shown once. It never overwrites a file.
func CreateFirstRun(dataDir string) (path, password string, err error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", "", err
	}
	path = filepath.Join(dataDir, "config.yaml")
	password, err = CreateConfig(path, 0, 0, "")
	return path, password, err
}

// CreateConfig writes a new config.yaml at path with user "admin", a random password
// (returned so it can be shown once), when non-zero the default main ports and, when not
// empty, the web UI listen address (default ":8443"). It never overwrites a file.
func CreateConfig(path string, httpPort, httpsPort int, listenAddr string) (password string, err error) {
	if listenAddr == "" {
		listenAddr = ":8443"
	}
	if strings.ContainsAny(listenAddr, "\"\r\n#") {
		return "", fmt.Errorf("invalid listen address %q", listenAddr)
	}
	password, err = RandomPassword(20)
	if err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", err
	}
	ports := "# http_port: 80\n# https_port: 443\n"
	if httpPort > 0 || httpsPort > 0 {
		ports = ""
		if httpPort > 0 {
			ports += fmt.Sprintf("http_port: %d\n", httpPort)
		}
		if httpsPort > 0 {
			ports += fmt.Sprintf("https_port: %d\n", httpsPort)
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("%s already exists", path)
		}
		return "", err
	}
	if _, err := fmt.Fprintf(f, firstRunTemplate, string(hash), ports, listenAddr); err != nil {
		return "", errors.Join(err, f.Close())
	}
	return password, f.Close()
}
