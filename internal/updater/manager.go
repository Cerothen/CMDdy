package updater

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/safehttp"
)

// Status is what the Updates tab shows.
type Status struct {
	Current      string      `json:"current"`
	Latest       *Release    `json:"latest,omitempty"`
	Available    bool        `json:"available"`
	CheckedAt    *time.Time  `json:"checked_at,omitempty"`
	NextCheck    *time.Time  `json:"next_check,omitempty"`
	Error        string      `json:"error,omitempty"`
	Installing   bool        `json:"installing"`
	InstallError string      `json:"install_error,omitempty"`
	Install      InstallInfo `json:"install"`
}

// Manager runs scheduled checks and installs updates.
type Manager struct {
	Version  string
	Exe      string
	API      string
	Client   *http.Client
	Settings func() models.UpdateSettings
	// OnAvailable is called once per newly found release (notifications).
	OnAvailable func(r Release)
	// OnInstalled is called after the new executable is in place, before Restart.
	OnInstalled func(from, to string)
	// Restart asks the program to shut down cleanly and start the new executable.
	Restart func()

	// PackageTimeout is how long a package manager update may take before the install is
	// reported as failed (it normally stops and restarts CMDdy well before). 0 = 10 minutes.
	PackageTimeout time.Duration
	// DetachCmd starts the package update outside this process (nil = Detach).
	DetachCmd func(argv []string) error
	// SpoolDir and StatusDir are the update helper's directories ("" = the package's).
	SpoolDir, StatusDir string
	// HelperPoll is how often the helper's status is read (0 = 2 seconds).
	HelperPoll time.Duration

	mu        sync.Mutex
	st        Status
	notified  string
	lastCheck time.Time
	rels      []Release // the release list of the last successful fetch
	relsAt    time.Time
	autoTried string // release the automatic update last tried to install
	inst      InstallInfo
	once      sync.Once
	start     time.Time
}

// ErrNoUpdate means there is nothing newer to install.
var ErrNoUpdate = errors.New("no newer release is known; check for updates first")

func (m *Manager) info() InstallInfo {
	m.once.Do(func() { m.inst = Detect(m.Exe) })
	return m.inst
}

func (m *Manager) ua() string { return "CMDdy/" + m.Version + " (update check)" }

func (m *Manager) client() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return safehttp.Client(10 * time.Minute)
}

// Status returns the current state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.st
	st.Current = m.Version
	st.Install = m.info()
	if !m.lastCheck.IsZero() {
		t := m.lastCheck
		st.CheckedAt = &t
	}
	if s := m.Settings(); s.Mode != models.UpdateOff {
		next := time.Now()
		if !m.lastCheck.IsZero() {
			next = m.lastCheck.Add(time.Duration(s.IntervalHours) * time.Hour)
		}
		st.NextCheck = &next
	}
	return st
}

// Check asks GitHub for the newest release on the configured channel.
func (m *Manager) Check(ctx context.Context) Status {
	s := m.Settings()
	api := m.API
	if api == "" {
		api = DefaultAPI
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rels, err := FetchReleases(ctx, m.client(), api, m.ua())
	m.mu.Lock()
	m.lastCheck = time.Now()
	var found *Release
	notify := false
	if err != nil {
		// Keep what the last good check found; only report the error.
		m.st.Error = err.Error()
	} else {
		m.st.Error = ""
		m.rels, m.relsAt = rels, m.lastCheck
		found = Newest(rels, s.Channel == models.UpdatePrerelease)
		m.st.Latest = found
		m.st.Available = found != nil && Valid(m.Version) && Compare(found.Tag, m.Version) > 0
		notify = m.st.Available && m.notified != found.Tag
		if notify {
			m.notified = found.Tag
		}
	}
	m.mu.Unlock()
	if notify && m.OnAvailable != nil {
		m.OnAvailable(*found)
	}
	return m.Status()
}

// Install downloads and verifies the known newer release, puts it in place and
// restarts. It returns once the install has started; Status shows progress.
func (m *Manager) Install() error {
	m.mu.Lock()
	if !m.st.Available || m.st.Latest == nil {
		m.mu.Unlock()
		if err := m.canInstall(); err != nil {
			return err
		}
		return ErrNoUpdate
	}
	rel := *m.st.Latest
	m.mu.Unlock()
	return m.begin(rel)
}

// canInstall reports why nothing can be installed right now (nil = it can).
func (m *Manager) canInstall() error {
	if in := m.info(); !in.SelfUpdate {
		return errors.New(in.Reason)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.Installing {
		return errors.New("an update is already being installed")
	}
	return nil
}

// begin starts installing rel in the background.
func (m *Manager) begin(rel Release) error {
	if err := m.canInstall(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.st.Installing { // started by another request meanwhile
		m.mu.Unlock()
		return errors.New("an update is already being installed")
	}
	m.st.Installing, m.st.InstallError = true, ""
	m.mu.Unlock()
	go m.install(rel)
	return nil
}

// ErrSameVersion means the chosen release is the one running.
var ErrSameVersion = errors.New("this release is already installed")

// InstallTag installs the release with this tag, newer or older than the running
// version (older ones are a downgrade, which the caller must have confirmed).
func (m *Manager) InstallTag(ctx context.Context, tag string) error {
	if err := m.canInstall(); err != nil {
		return err
	}
	rels, err := m.Releases(ctx)
	if err != nil {
		return err
	}
	for _, r := range rels {
		if r.Tag != tag {
			continue
		}
		if Valid(m.Version) && Compare(r.Tag, m.Version) == 0 {
			return ErrSameVersion
		}
		return m.begin(r)
	}
	return fmt.Errorf("release %s not found", tag)
}

// Releases returns the published releases, newest first, from the last fetch when it
// is under 10 minutes old (GitHub limits unauthenticated API calls).
func (m *Manager) Releases(ctx context.Context) ([]Release, error) {
	m.mu.Lock()
	if m.rels != nil && time.Since(m.relsAt) < 10*time.Minute {
		out := append([]Release(nil), m.rels...)
		m.mu.Unlock()
		return SortByDate(out), nil
	}
	m.mu.Unlock()
	api := m.API
	if api == "" {
		api = DefaultAPI
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rels, err := FetchReleases(ctx, m.client(), api, m.ua())
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.rels, m.relsAt = rels, time.Now()
	m.mu.Unlock()
	return SortByDate(append([]Release(nil), rels...)), nil
}

// SortByDate orders releases newest first (by publish time, then version).
func SortByDate(rels []Release) []Release {
	sort.SliceStable(rels, func(i, j int) bool {
		if !rels[i].Published.Equal(rels[j].Published) {
			return rels[i].Published.After(rels[j].Published)
		}
		return Compare(rels[i].Tag, rels[j].Tag) > 0
	})
	return rels
}

func (m *Manager) failInstall(rel Release, err error) {
	log.Printf("update to %s failed: %v", rel.Tag, err)
	m.mu.Lock()
	m.st.Installing, m.st.InstallError = false, err.Error()
	m.mu.Unlock()
}

func (m *Manager) install(rel Release) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if in := m.info(); in.Kind == KindPackage && in.Helper {
		m.helperInstall(rel, in)
		return
	} else if in.Kind == KindPackage {
		// The package manager replaces CMDdy and restarts the service: hand the update to
		// "cmddy --update" running outside this service, which stops it first.
		detach := m.DetachCmd
		if detach == nil {
			detach = Detach
		}
		err := detach(PackageUpdateCommand(m.Exe, rel.Tag, os.Geteuid() == 0))
		if err != nil {
			m.failInstall(rel, err)
			return
		}
		log.Printf("started the %s update of %s to %s", in.Manager, m.Version, rel.Tag)
		if m.OnInstalled != nil {
			m.OnInstalled(m.Version, rel.Tag)
		}
		// The update stops this process. If it is still running much later, the update
		// failed (for example sudo asked for a password): say so instead of "installing" forever.
		wait := m.PackageTimeout
		if wait <= 0 {
			wait = 10 * time.Minute
		}
		time.AfterFunc(wait, func() {
			m.failInstall(rel, fmt.Errorf("the %s update to %s did not finish; run \"sudo cmddy --update --update-to %s\" on the server to see why", in.Manager, rel.Tag, rel.Tag))
		})
		return
	}
	bin, err := Download(ctx, m.client(), &rel, runtime.GOOS, runtime.GOARCH, m.ua())
	if err == nil {
		err = Replace(m.Exe, bin, rel.Tag)
	}
	if err != nil {
		m.failInstall(rel, err)
		return
	}
	log.Printf("updated %s to %s; restarting", m.Version, rel.Tag)
	if m.OnInstalled != nil {
		m.OnInstalled(m.Version, rel.Tag)
	}
	if m.Restart != nil {
		m.Restart()
		return
	}
	m.mu.Lock()
	m.st.Installing = false
	m.mu.Unlock()
}

// helperInstall asks the package's root update helper to install rel and watches its
// status. The helper restarts CMDdy when it succeeds; a failure, or no restart within
// PackageTimeout, is reported as a failed install.
func (m *Manager) helperInstall(rel Release, in InstallInfo) {
	spool, stat := m.SpoolDir, m.StatusDir
	if spool == "" {
		spool = SpoolDir
	}
	if stat == "" {
		stat = StatusDir
	}
	asked := time.Now()
	if err := RequestUpdate(spool, rel.Tag); err != nil {
		m.failInstall(rel, fmt.Errorf("asking the update helper to install %s: %v", rel.Tag, err))
		return
	}
	log.Printf("asked the update helper to install %s (%s)", rel.Tag, in.Manager)
	if m.OnInstalled != nil {
		m.OnInstalled(m.Version, rel.Tag)
	}
	wait, poll := m.PackageTimeout, m.HelperPoll
	if wait <= 0 {
		wait = 10 * time.Minute
	}
	if poll <= 0 {
		poll = 2 * time.Second
	}
	for end := time.Now().Add(wait); time.Now().Before(end); {
		time.Sleep(poll)
		s, err := ReadStatus(stat)
		if err == nil && s.Tag == rel.Tag && s.State == HelperFailed && !s.At.Before(asked) {
			m.failInstall(rel, fmt.Errorf("the update helper could not install %s: %s", rel.Tag, s.Error))
			return
		}
	}
	m.failInstall(rel, fmt.Errorf("the update helper did not install %s; see %s/%s (and \"journalctl -u cmddy-update\" on systemd)", rel.Tag, stat, statusName))
}

// Run checks on the configured schedule until stop is closed, and installs new
// releases by itself in "auto" mode. The first check waits a couple of minutes after start.
func (m *Manager) Run(stop <-chan struct{}) {
	Cleanup(m.Exe)
	m.start = time.Now()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			m.Tick(context.Background(), now)
		}
	}
}

// Tick runs one round of the schedule at now: a check when one is due and, in "auto"
// mode, the install of a newer release found by this or an earlier (also manual) check.
// Each release is tried automatically once, so a failing install is not repeated every
// minute; a newer release, or a manual Install, tries again.
func (m *Manager) Tick(ctx context.Context, now time.Time) {
	s := m.Settings()
	if s.Mode == models.UpdateOff || (!m.start.IsZero() && now.Sub(m.start) < 2*time.Minute) {
		return
	}
	m.mu.Lock()
	due := m.lastCheck.IsZero() || now.Sub(m.lastCheck) >= time.Duration(s.IntervalHours)*time.Hour
	m.mu.Unlock()
	st := m.Status()
	if due {
		st = m.Check(ctx)
	}
	if s.Mode != models.UpdateAuto || !st.Available || st.Latest == nil || !st.Install.SelfUpdate || st.Installing {
		return
	}
	m.mu.Lock()
	tried := m.autoTried == st.Latest.Tag
	m.autoTried = st.Latest.Tag
	m.mu.Unlock()
	if tried {
		return
	}
	log.Printf("automatic update: installing %s", st.Latest.Tag)
	if err := m.Install(); err != nil {
		log.Printf("automatic update: %v", err)
	}
}

// PackageUpdateCommand is the command that installs tag with "cmddy --update" outside
// the running service: through systemd-run where systemd runs (so stopping the service
// doesn't stop the update) and through sudo when not running as root.
func PackageUpdateCommand(exe, tag string, root bool) []string {
	argv := []string{exe, "--update", "--update-to", tag}
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if _, err := exec.LookPath("systemd-run"); err == nil {
			unit := "cmddy-update-" + strconv.FormatInt(time.Now().Unix(), 10)
			argv = append([]string{"systemd-run", "--collect", "--quiet", "--unit", unit, "--"}, argv...)
		}
	}
	if !root {
		argv = append([]string{"sudo", "-n"}, argv...)
	}
	return argv
}
