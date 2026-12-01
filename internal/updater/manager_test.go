package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// fakeGitHub serves a release list and, per release, an archive whose executable is a
// shell script printing "cmddy <version>" (so Replace's --version check passes).
type fakeGitHub struct {
	srv     *httptest.Server
	fail    atomic.Bool // the release list answers 500
	badSum  atomic.Bool // SHA256SUMS lists a wrong checksum
	listed  atomic.Int32
	tags    []string
	pre     map[string]bool
	archive map[string][]byte
}

func newFakeGitHub(t *testing.T, tags ...string) *fakeGitHub {
	t.Helper()
	g := &fakeGitHub{tags: tags, pre: map[string]bool{}, archive: map[string][]byte{}}
	for _, tag := range tags {
		g.archive[tag] = archiveFor(t, "#!/bin/sh\necho cmddy "+strings.TrimPrefix(tag, "v")+"\n")
	}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases" {
			g.listed.Add(1)
			if g.fail.Load() {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			var list []map[string]interface{}
			for i, tag := range g.tags {
				name := ArchiveName(tag, runtime.GOOS, runtime.GOARCH)
				list = append(list, map[string]interface{}{
					"tag_name": tag, "name": "CMDdy " + tag, "html_url": "https://example.invalid/" + tag, "body": "notes " + tag,
					"prerelease": g.pre[tag], "published_at": time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC),
					"assets": []map[string]interface{}{
						{"name": name, "browser_download_url": g.srv.URL + "/dl/" + tag + "/" + name},
						{"name": "SHA256SUMS", "browser_download_url": g.srv.URL + "/dl/" + tag + "/SHA256SUMS"},
					}})
			}
			_ = json.NewEncoder(w).Encode(list)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/dl/"), "/")
		if len(parts) != 2 || g.archive[parts[0]] == nil {
			http.NotFound(w, r)
			return
		}
		tag, file := parts[0], parts[1]
		if file == "SHA256SUMS" {
			sum := sha(g.archive[tag])
			if g.badSum.Load() {
				sum = strings.Repeat("0", 64)
			}
			fmt.Fprintf(w, "%s  %s\n", sum, ArchiveName(tag, runtime.GOOS, runtime.GOARCH))
			return
		}
		_, _ = w.Write(g.archive[tag])
	}))
	t.Cleanup(g.srv.Close)
	return g
}

type testMgr struct {
	*Manager
	set      models.UpdateSettings
	restarts chan struct{}
	mu       sync.Mutex
	notified []string
}

func newTestMgr(t *testing.T, g *fakeGitHub, version string) *testMgr {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake release executable is a shell script")
	}
	exe := filepath.Join(t.TempDir(), "cmddy")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho cmddy "+version+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	tm := &testMgr{set: models.UpdateSettings{Mode: models.UpdateNotify, Channel: models.UpdatePrerelease, IntervalHours: 12}, restarts: make(chan struct{}, 4)}
	tm.Manager = &Manager{Version: version, Exe: exe, API: g.srv.URL + "/releases", Client: g.srv.Client(),
		Settings: func() models.UpdateSettings { return tm.set },
		OnAvailable: func(r Release) {
			tm.mu.Lock()
			tm.notified = append(tm.notified, r.Tag)
			tm.mu.Unlock()
		},
		Restart: func() { tm.restarts <- struct{}{} },
	}
	return tm
}

func (tm *testMgr) waitRestart(t *testing.T) {
	t.Helper()
	select {
	case <-tm.restarts:
	case <-time.After(20 * time.Second):
		t.Fatalf("no restart; status %+v", tm.Status())
	}
}

func (tm *testMgr) waitFailed(t *testing.T) string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if st := tm.Status(); !st.Installing && st.InstallError != "" {
			return st.InstallError
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("install did not fail; status %+v", tm.Status())
	return ""
}

func exeVersion(t *testing.T, exe string) string {
	t.Helper()
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.Split(string(b), "\n")[1], "echo cmddy "))
}

// Manual update: check, install the newer release, the executable is replaced and
// CMDdy restarts.
func TestManualUpdate(t *testing.T) {
	g := newFakeGitHub(t, "v2026.01.01.0000", "v2026.02.01.0000")
	tm := newTestMgr(t, g, "2026.01.01.0000")
	if err := tm.Install(); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("install before a check: %v", err)
	}
	st := tm.Check(context.Background())
	if !st.Available || st.Latest.Tag != "v2026.02.01.0000" {
		t.Fatalf("check: %+v", st)
	}
	if err := tm.Install(); err != nil {
		t.Fatal(err)
	}
	if err := tm.Install(); err == nil {
		t.Error("a second install while one runs must be refused")
	}
	tm.waitRestart(t)
	if v := exeVersion(t, tm.Exe); v != "2026.02.01.0000" {
		t.Errorf("executable reports %s after the update", v)
	}
	for _, left := range []string{tm.Exe + ".new", tm.Exe + ".old"} {
		if _, err := os.Stat(left); err == nil {
			t.Errorf("%s left behind", left)
		}
	}
}

// A bad checksum is reported, nothing is replaced, and a later install can try again.
func TestManualUpdateBadChecksum(t *testing.T) {
	g := newFakeGitHub(t, "v2026.02.01.0000")
	g.badSum.Store(true)
	tm := newTestMgr(t, g, "2026.01.01.0000")
	tm.Check(context.Background())
	if err := tm.Install(); err != nil {
		t.Fatal(err)
	}
	if msg := tm.waitFailed(t); !strings.Contains(msg, "checksum mismatch") {
		t.Errorf("error %q", msg)
	}
	if v := exeVersion(t, tm.Exe); v != "2026.01.01.0000" {
		t.Errorf("executable changed to %s", v)
	}
	g.badSum.Store(false)
	if err := tm.Install(); err != nil {
		t.Fatalf("retry: %v", err)
	}
	tm.waitRestart(t)
}

// A failing check after a successful one keeps the found release and must not crash
// (it used to dereference a nil release).
func TestCheckFailureKeepsLastResult(t *testing.T) {
	g := newFakeGitHub(t, "v2026.02.01.0000")
	tm := newTestMgr(t, g, "2026.01.01.0000")
	tm.Check(context.Background())
	tm.notified = nil
	g.fail.Store(true)
	st := tm.Check(context.Background())
	if st.Error == "" || !st.Available || st.Latest == nil {
		t.Errorf("after a failed re-check: %+v", st)
	}
	if len(tm.notified) != 0 {
		t.Errorf("a failed check notified %v", tm.notified)
	}
}

// Automatic mode: the scheduled tick checks and installs; each release is tried once.
func TestAutoUpdate(t *testing.T) {
	g := newFakeGitHub(t, "v2026.02.01.0000")
	tm := newTestMgr(t, g, "2026.01.01.0000")
	tm.set.Mode = models.UpdateOff
	now := time.Now()
	tm.Tick(context.Background(), now)
	if g.listed.Load() != 0 {
		t.Fatal("mode off must not check")
	}

	tm.set.Mode = models.UpdateNotify
	tm.Tick(context.Background(), now)
	if g.listed.Load() != 1 || tm.Status().Installing {
		t.Fatal("notify mode checks but does not install")
	}
	tm.Tick(context.Background(), now.Add(time.Hour))
	if g.listed.Load() != 1 {
		t.Fatal("a check must wait for the interval")
	}
	if len(tm.notified) != 1 {
		t.Errorf("notified %v", tm.notified)
	}

	// Switching to auto installs the release the earlier check found, without waiting.
	g.badSum.Store(true)
	tm.set.Mode = models.UpdateAuto
	tm.Tick(context.Background(), now.Add(2*time.Hour))
	tm.waitFailed(t)
	tm.Tick(context.Background(), now.Add(3*time.Hour))
	if st := tm.Status(); st.Installing {
		t.Fatal("a failed automatic install must not be retried every tick")
	}

	// A newer release is tried again.
	g.badSum.Store(false)
	g.tags = append(g.tags, "v2026.03.01.0000")
	g.archive["v2026.03.01.0000"] = archiveFor(t, "#!/bin/sh\necho cmddy 2026.03.01.0000\n")
	tm.Tick(context.Background(), now.Add(13*time.Hour))
	tm.waitRestart(t)
	if v := exeVersion(t, tm.Exe); v != "2026.03.01.0000" {
		t.Errorf("auto update installed %s", v)
	}
}

// The first scheduled check waits two minutes after start.
func TestTickWaitsAfterStart(t *testing.T) {
	g := newFakeGitHub(t, "v2026.02.01.0000")
	tm := newTestMgr(t, g, "2026.01.01.0000")
	tm.start = time.Now()
	tm.Tick(context.Background(), tm.start.Add(time.Minute))
	if g.listed.Load() != 0 {
		t.Fatal("checked during the first two minutes")
	}
	tm.Tick(context.Background(), tm.start.Add(3*time.Minute))
	if g.listed.Load() != 1 {
		t.Fatal("no check after two minutes")
	}
}

// Releases are listed newest first; any listed release can be installed, including an
// older one (a downgrade), but not the running one.
func TestReleasesAndInstallTag(t *testing.T) {
	g := newFakeGitHub(t, "v2026.01.01.0000", "v2026.02.01.0000", "v2026.03.01.0000")
	g.pre["v2026.03.01.0000"] = true
	tm := newTestMgr(t, g, "2026.02.01.0000")
	rels, err := tm.Releases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, r := range rels {
		tags = append(tags, r.Tag)
	}
	if strings.Join(tags, " ") != "v2026.03.01.0000 v2026.02.01.0000 v2026.01.01.0000" || !rels[0].Prerelease {
		t.Fatalf("releases %v", tags)
	}
	if _, err := tm.Releases(context.Background()); err != nil || g.listed.Load() != 1 {
		t.Errorf("the list must be cached: %d fetches", g.listed.Load())
	}
	if err := tm.InstallTag(context.Background(), "v2026.02.01.0000"); !errors.Is(err, ErrSameVersion) {
		t.Errorf("installing the running version: %v", err)
	}
	if err := tm.InstallTag(context.Background(), "v2025.01.01.0000"); err == nil {
		t.Error("an unknown release must fail")
	}
	if err := tm.InstallTag(context.Background(), "v2026.01.01.0000"); err != nil {
		t.Fatal(err)
	}
	tm.waitRestart(t)
	if v := exeVersion(t, tm.Exe); v != "2026.01.01.0000" {
		t.Errorf("downgrade installed %s", v)
	}
}

// A package update runs outside CMDdy; if CMDdy is still running long after, the
// install is reported as failed instead of "installing" forever.
func TestPackageUpdateTimeout(t *testing.T) {
	g := newFakeGitHub(t, "v2026.02.01.0000")
	tm := newTestMgr(t, g, "2026.01.01.0000")
	tm.once.Do(func() { tm.inst = InstallInfo{Kind: KindPackage, SelfUpdate: true, Manager: PMDpkg} })
	var ran []string
	tm.DetachCmd = func(argv []string) error { ran = argv; return nil }
	tm.PackageTimeout = 50 * time.Millisecond
	tm.Check(context.Background())
	if err := tm.Install(); err != nil {
		t.Fatal(err)
	}
	if msg := tm.waitFailed(t); !strings.Contains(msg, "did not finish") {
		t.Errorf("error %q", msg)
	}
	if !strings.Contains(strings.Join(ran, " "), "--update --update-to v2026.02.01.0000") {
		t.Errorf("command %v", ran)
	}
	tm.DetachCmd = func([]string) error { return errors.New("no sudo") }
	if err := tm.Install(); err != nil {
		t.Fatal(err)
	}
	if msg := tm.waitFailed(t); msg != "no sudo" {
		t.Errorf("error %q", msg)
	}
}
