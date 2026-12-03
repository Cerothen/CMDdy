//go:build linux || freebsd || darwin

package updater

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// helperDirs makes a spool and a status directory owned by the test's user, who stands
// in for root.
func helperDirs(t *testing.T) (spool, status string) {
	t.Helper()
	old := rootUID
	rootUID = uint32(os.Getuid())
	t.Cleanup(func() { rootUID = old })
	base := t.TempDir()
	spool, status = filepath.Join(base, "spool"), filepath.Join(base, "status")
	if err := os.Mkdir(spool, 0o770); err != nil {
		t.Fatal(err)
	}
	return spool, status
}

func TestHelperRequestRoundTrip(t *testing.T) {
	spool, _ := helperDirs(t)
	if !HelperReady(spool) {
		t.Fatal("spool not ready")
	}
	if _, err := TakeRequest(spool); err != ErrNoRequest {
		t.Fatalf("empty spool: %v", err)
	}
	if err := RequestUpdate(spool, "not a tag; rm -rf /"); err == nil {
		t.Error("a bad tag must be refused")
	}
	if err := RequestUpdate(spool, "v2026.12.02.0100"); err != nil {
		t.Fatal(err)
	}
	tag, err := TakeRequest(spool)
	if err != nil || tag != "v2026.12.02.0100" {
		t.Fatalf("tag %q, %v", tag, err)
	}
	if _, err := TakeRequest(spool); err != ErrNoRequest {
		t.Errorf("the request must be removed once taken: %v", err)
	}
	if ents, _ := os.ReadDir(spool); len(ents) != 0 {
		t.Errorf("spool left with %d entries", len(ents))
	}
}

func TestHelperRejectsTricks(t *testing.T) {
	spool, _ := helperDirs(t)
	req := filepath.Join(spool, requestName)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("v2026.12.02.0100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		make func() error
	}{
		{"symlink", func() error { return os.Symlink(secret, req) }},
		{"hard link", func() error { return os.Link(secret, req) }},
		{"directory", func() error { return os.Mkdir(req, 0o700) }},
		{"fifo", func() error { return syscall.Mkfifo(req, 0o600) }},
		{"too large", func() error { return os.WriteFile(req, []byte(strings.Repeat("v", 1000)), 0o600) }},
		{"not a tag", func() error { return os.WriteFile(req, []byte("../../etc/passwd\n"), 0o600) }},
	}
	for _, c := range cases {
		if err := c.make(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if tag, err := TakeRequest(spool); err == nil || err == ErrNoRequest {
			t.Errorf("%s: accepted (%q, %v)", c.name, tag, err)
		}
		_ = os.RemoveAll(req)
	}
	if b, _ := os.ReadFile(secret); string(b) != "v2026.12.02.0100\n" {
		t.Error("the link target was changed")
	}
	// A spool that is a symlink or writable by everyone is refused.
	link := filepath.Join(t.TempDir(), "spool")
	if err := os.Symlink(spool, link); err != nil {
		t.Fatal(err)
	}
	if _, err := TakeRequest(link); err == nil || err == ErrNoRequest {
		t.Errorf("symlinked spool: %v", err)
	}
	if HelperReady(link) {
		t.Error("symlinked spool must not count as ready")
	}
	if err := os.Chmod(spool, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := TakeRequest(spool); err == nil || err == ErrNoRequest {
		t.Errorf("world-writable spool: %v", err)
	}
}

func TestHelperStatusAndLock(t *testing.T) {
	_, status := helperDirs(t)
	unlock, err := LockHelper(status)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockHelper(status); err != ErrHelperBusy {
		t.Errorf("second lock: %v", err)
	}
	unlock()
	want := HelperStatus{Tag: "v2026.12.02.0100", State: HelperFailed, Error: "boom", At: time.Now().UTC().Truncate(time.Second)}
	if err := WriteStatus(status, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadStatus(status)
	if err != nil || got != want {
		t.Errorf("status %+v, %v", got, err)
	}
	if st, _ := os.Stat(filepath.Join(status, statusName)); st.Mode().Perm() != 0o644 {
		t.Errorf("status mode %v", st.Mode())
	}
}

// A package install without root goes through the helper: CMDdy writes the request and
// reports the helper's failure.
func TestHelperInstall(t *testing.T) {
	spool, status := helperDirs(t)
	g := newFakeGitHub(t, "v2026.02.01.0000")
	tm := newTestMgr(t, g, "2026.01.01.0000")
	tm.once.Do(func() { tm.inst = InstallInfo{Kind: KindPackage, SelfUpdate: true, Helper: true, Manager: PMDpkg} })
	tm.DetachCmd = func([]string) error { t.Error("the helper path must not run a command"); return nil }
	tm.SpoolDir, tm.StatusDir = spool, status
	tm.HelperPoll, tm.PackageTimeout = 10*time.Millisecond, 5*time.Second
	tm.Check(context.Background())
	if err := tm.Install(); err != nil {
		t.Fatal(err)
	}
	var tag string
	for i := 0; i < 200 && tag == ""; i++ {
		time.Sleep(10 * time.Millisecond)
		tag, _ = TakeRequest(spool)
	}
	if tag != "v2026.02.01.0000" {
		t.Fatalf("request %q", tag)
	}
	if err := WriteStatus(status, HelperStatus{Tag: tag, State: HelperFailed, Error: "checksum mismatch", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if msg := tm.waitFailed(t); !strings.Contains(msg, "checksum mismatch") {
		t.Errorf("error %q", msg)
	}
	// No answer at all: reported once the timeout passes.
	tm.PackageTimeout = 50 * time.Millisecond
	if err := tm.Install(); err != nil {
		t.Fatal(err)
	}
	if msg := tm.waitFailed(t); !strings.Contains(msg, "did not install") {
		t.Errorf("error %q", msg)
	}
}
