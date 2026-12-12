package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Cerothen/CMDdy/internal/models"
)

// KeyFileName is the key CMDdy creates when it sets up key login for the tunnel.
const KeyFileName = "id_tunnel_ed25519"

// keyComment marks the key CMDdy added to the server's authorized_keys.
const keyComment = "cmddy-tunnel"

// installedMark is printed by the install command when the key is in place.
const installedMark = "CMDDY_KEY_INSTALLED"

// newTunnelKey creates an Ed25519 key without a passphrase, writes it to dir/KeyFileName
// (readable only by CMDdy's user) and returns its path, its authorized_keys line and a
// signer for it.
func newTunnelKey(dir string) (path, authLine string, signer ssh.Signer, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, keyComment)
	if err != nil {
		return "", "", nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", nil, err
	}
	signer, err = ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", "", nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", nil, err
	}
	path = filepath.Join(dir, KeyFileName)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", "", nil, err
	}
	_ = os.Chmod(path, 0o600)
	authLine = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + keyComment
	return path, authLine, signer, nil
}

// installKeyCommand returns a POSIX shell command that adds authLine to the login's
// ~/.ssh/authorized_keys once (creating the file with the permissions sshd requires) and
// prints installedMark. authLine holds only base64 text, spaces and keyComment, so it is
// safe inside the double quotes.
func installKeyCommand(authLine string) string {
	script := `umask 077; d="$HOME/.ssh"; f="$d/authorized_keys"; k="` + authLine + `"; ` +
		`mkdir -p "$d" && touch "$f" && ` +
		`{ grep -qxF "$k" "$f" || { [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ] && echo >> "$f"; echo "$k" >> "$f"; }; } && ` +
		`chmod 700 "$d" && chmod 600 "$f" && grep -qxF "$k" "$f" && echo ` + installedMark
	return "sh -c '" + script + "'"
}

// ErrNotPassword is returned by SetUpKeyLogin when the tunnel doesn't log in with a password.
var ErrNotPassword = errors.New("the tunnel already logs in with a key")

// SetUpKeyLogin replaces password login with a key while the tunnel is connected with a
// password: it creates a key in Dir(), adds its public half to the login's
// ~/.ssh/authorized_keys on the server, checks that the server accepts it, and returns
// the key's path. The settings are left to the caller.
func (m *Manager) SetUpKeyLogin(ctx context.Context, s models.TunnelSettings) (string, error) {
	if s.Auth != "password" {
		return "", ErrNotPassword
	}
	if st := m.Status(); st.Client == "plink" {
		return "", fmt.Errorf("plink.exe needs a PuTTY .ppk key: switch the SSH client to built-in first")
	}
	path, line, signer, err := newTunnelKey(m.Dir())
	if err != nil {
		return "", fmt.Errorf("the key can't be created: %v", err)
	}
	fail := func(e error) (string, error) {
		_ = os.Remove(path)
		return "", e
	}
	out, err := m.RunRemote(ctx, installKeyCommand(line))
	if err != nil {
		if errors.Is(err, ErrNotConnected) {
			return fail(err)
		}
		return fail(fmt.Errorf("the key could not be added to ~/.ssh/authorized_keys on the server (it needs a POSIX shell and a login allowed to run commands): %v", err))
	}
	if !strings.Contains(out, installedMark) {
		return fail(fmt.Errorf("the server did not confirm that the key was added to ~/.ssh/authorized_keys"))
	}
	if err := m.checkKeyLogin(ctx, s, signer); err != nil {
		return fail(fmt.Errorf("the key was added on the server, but logging in with it failed (is PubkeyAuthentication off in its sshd_config?): %v", err))
	}
	m.logf("[tunnel] key login set up: added %s to ~/.ssh/authorized_keys of %s on the server", ssh.FingerprintSHA256(signer.PublicKey()), s.User)
	return path, nil
}

// checkKeyLogin opens a separate SSH connection that may only use the key, to prove the
// server accepts it before the password is dropped. The server must present the key the
// tunnel already trusts.
func (m *Manager) checkKeyLogin(ctx context.Context, s models.TunnelSettings, signer ssh.Signer) error {
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	hostKey := func(host string, remote net.Addr, key ssh.PublicKey) error {
		if known := strings.TrimSpace(s.HostKey); known != "" {
			if !strings.Contains(known, ssh.FingerprintSHA256(key)) {
				return errHostKeyChanged
			}
			return nil
		}
		cb, err := knownhosts.New(filepath.Join(m.Dir(), "known_hosts"))
		if err != nil {
			return fmt.Errorf("the server's host key is not known yet")
		}
		return cb(host, remote, key)
	}
	cfg := &ssh.ClientConfig{User: s.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKey, Timeout: 20 * time.Second, ClientVersion: "SSH-2.0-cmddy"}
	d := net.Dialer{Timeout: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		return err
	}
	return ssh.NewClient(cc, chans, reqs).Close()
}
