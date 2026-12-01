package updater

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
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

	mu        sync.Mutex
	st        Status
	notified  string
	lastCheck time.Time
	inst      InstallInfo
	once      sync.Once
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
	return &http.Client{Timeout: 10 * time.Minute}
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
	if err != nil {
		m.st.Error = err.Error()
	} else {
		m.st.Error = ""
		found = Newest(rels, s.Channel == models.UpdatePrerelease)
		m.st.Latest = found
		m.st.Available = found != nil && Valid(m.Version) && Compare(found.Tag, m.Version) > 0
	}
	notify := m.st.Available && m.notified != found.Tag
	if notify {
		m.notified = found.Tag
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
	in := m.info()
	if !in.SelfUpdate {
		return errors.New(in.Reason)
	}
	m.mu.Lock()
	if m.st.Installing {
		m.mu.Unlock()
		return errors.New("an update is already being installed")
	}
	if !m.st.Available || m.st.Latest == nil {
		m.mu.Unlock()
		return ErrNoUpdate
	}
	rel := *m.st.Latest
	m.st.Installing, m.st.InstallError = true, ""
	m.mu.Unlock()
	go m.install(rel)
	return nil
}

func (m *Manager) install(rel Release) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if in := m.info(); in.Kind == KindPackage {
		// The package manager replaces CMDdy and restarts the service: hand the update to
		// "cmddy --update" running outside this service, which stops it first.
		err := Detach(PackageUpdateCommand(m.Exe, rel.Tag, os.Geteuid() == 0))
		if err != nil {
			log.Printf("update to %s failed: %v", rel.Tag, err)
			m.mu.Lock()
			m.st.Installing, m.st.InstallError = false, err.Error()
			m.mu.Unlock()
			return
		}
		log.Printf("started the %s update of %s to %s", in.Manager, m.Version, rel.Tag)
		if m.OnInstalled != nil {
			m.OnInstalled(m.Version, rel.Tag)
		}
		return
	}
	bin, err := Download(ctx, m.client(), &rel, runtime.GOOS, runtime.GOARCH, m.ua())
	if err == nil {
		err = Replace(m.Exe, bin, rel.Tag)
	}
	if err != nil {
		log.Printf("update to %s failed: %v", rel.Tag, err)
		m.mu.Lock()
		m.st.Installing, m.st.InstallError = false, err.Error()
		m.mu.Unlock()
		return
	}
	log.Printf("updated %s to %s; restarting", m.Version, rel.Tag)
	if m.OnInstalled != nil {
		m.OnInstalled(m.Version, rel.Tag)
	}
	if m.Restart != nil {
		m.Restart()
	}
}

// Run checks on the configured schedule until stop is closed, and installs new
// releases by itself in "auto" mode. The first check waits a couple of minutes after start.
func (m *Manager) Run(stop <-chan struct{}) {
	Cleanup(m.Exe)
	start := time.Now()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			s := m.Settings()
			if s.Mode == models.UpdateOff || now.Sub(start) < 2*time.Minute {
				continue
			}
			m.mu.Lock()
			due := m.lastCheck.IsZero() || now.Sub(m.lastCheck) >= time.Duration(s.IntervalHours)*time.Hour
			m.mu.Unlock()
			if !due {
				continue
			}
			st := m.Check(context.Background())
			if s.Mode == models.UpdateAuto && st.Available && st.Install.SelfUpdate && !st.Installing {
				if err := m.Install(); err != nil {
					log.Printf("automatic update: %v", err)
				}
			}
		}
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
