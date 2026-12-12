package tunnel

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestNewTunnelKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tunnel")
	path, line, signer, err := newTunnelKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ssh.ParsePrivateKey(b)
	if err != nil {
		t.Fatalf("written key does not parse: %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("authorized_keys line: %v", err)
	}
	if string(pub.Marshal()) != string(parsed.PublicKey().Marshal()) || string(pub.Marshal()) != string(signer.PublicKey().Marshal()) {
		t.Fatal("public key does not match the private key")
	}
	if !strings.HasPrefix(line, "ssh-ed25519 ") || !strings.HasSuffix(line, " "+keyComment) || strings.ContainsAny(line, `'"$`+"`\\") {
		t.Fatalf("unexpected line %q", line)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("key mode %v", fi.Mode().Perm())
		}
	}
}

// The install command adds the key once, keeps existing keys (even without a final
// newline) and sets the permissions sshd needs.
func TestInstallKeyCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	ak := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(ak, []byte("ssh-ed25519 AAAAexisting other"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, line, _, err := newTunnelKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cmd := installKeyCommand(line)
	if !strings.HasPrefix(cmd, "sh -c '") {
		t.Fatalf("command %q", cmd)
	}
	for i := 0; i < 2; i++ {
		c := exec.Command("sh", "-c", strings.TrimSuffix(strings.TrimPrefix(cmd, "sh -c '"), "'"))
		c.Env = append(os.Environ(), "HOME="+home)
		out, err := c.CombinedOutput()
		if err != nil || !strings.Contains(string(out), installedMark) {
			t.Fatalf("run %d: %v %s", i, err, out)
		}
	}
	b, _ := os.ReadFile(ak)
	want := "ssh-ed25519 AAAAexisting other\n" + line + "\n"
	if string(b) != want {
		t.Fatalf("authorized_keys = %q, want %q", b, want)
	}
	if fi, _ := os.Stat(ak); fi.Mode().Perm() != 0o600 {
		t.Fatalf("authorized_keys mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(ak)); fi.Mode().Perm() != 0o700 {
		t.Fatalf(".ssh mode %v", fi.Mode().Perm())
	}
}

func TestSetUpKeyLoginRefusals(t *testing.T) {
	m := New(t.TempDir())
	s := models.DefaultTunnelSettings()
	s.Host, s.User, s.Auth = "vps.example.com", "tun", "key"
	if _, err := m.SetUpKeyLogin(context.Background(), s); !errors.Is(err, ErrNotPassword) {
		t.Fatalf("key auth: %v", err)
	}
	s.Auth, s.Password = "password", "pw"
	if _, err := m.SetUpKeyLogin(context.Background(), s); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("not connected: %v", err)
	}
	if _, err := os.Stat(filepath.Join(m.Dir(), KeyFileName)); !os.IsNotExist(err) {
		t.Fatal("key left behind after a failed setup")
	}
}
