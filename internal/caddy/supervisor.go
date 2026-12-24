package caddy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/logfile"
	"github.com/Cerothen/CMDdy/internal/models"
)

// LogLine represents a single captured log line from the Caddy process.
type LogLine struct {
	Time    time.Time `json:"time"`
	Stream  string    `json:"stream"`
	Content string    `json:"content"`
}

// LogBuffer is a thread-safe ring buffer that stores log lines and fans out
// new entries to live subscribers.
type LogBuffer struct {
	mu    sync.RWMutex
	lines []LogLine
	max   int
	subs  map[string]chan LogLine
	file  *logfile.Writer // nil or off: lines stay in memory only
}

// Add appends a log line to the ring buffer and broadcasts it to all subscribers.
func (lb *LogBuffer) Add(stream, content string) {
	line := LogLine{
		Time:    time.Now(),
		Stream:  stream,
		Content: content,
	}

	lb.file.Write(line.Time, stream+" "+content)
	lb.mu.Lock()
	lb.lines = append(lb.lines, line)
	if len(lb.lines) > lb.max {
		lb.lines = lb.lines[len(lb.lines)-lb.max:]
	}
	// Snapshot subscribers while holding the lock.
	subs := make(map[string]chan LogLine, len(lb.subs))
	for id, ch := range lb.subs {
		subs[id] = ch
	}
	lb.mu.Unlock()

	// Fan out to subscribers outside the lock to avoid blocking writers.
	for _, ch := range subs {
		select {
		case ch <- line:
		default:
			// Subscriber is too slow; drop the line to avoid blocking.
		}
	}
}

// Last returns the most recent n log lines.
func (lb *LogBuffer) Last(n int) []LogLine {
	lb.mu.RLock()
	defer lb.mu.RUnlock()

	if n <= 0 || len(lb.lines) == 0 {
		return nil
	}
	if n > len(lb.lines) {
		n = len(lb.lines)
	}
	out := make([]LogLine, n)
	copy(out, lb.lines[len(lb.lines)-n:])
	return out
}

// Supervisor manages the lifecycle of a Caddy process.
type Supervisor struct {
	mu           sync.RWMutex
	cmd          *exec.Cmd
	done         chan struct{}
	running      bool
	pid          int
	startedAt    time.Time
	eventHook    func(kind, detail string)
	caddyBin     string
	adminAPI     string
	dataDir      string
	logBuffer    *LogBuffer
	statsTracker *SiteStatsTracker
	db           *database.DB
	lineHooks    []func(string)

	// Crash recovery
	stopRequested bool      // set by Stop(); an exit after this is expected
	restarts      int       // consecutive automatic restarts since the last stable run
	totalRestarts int       // automatic restarts since CMDdy started
	lastExit      string    // last unexpected exit reason
	lastExitAt    time.Time // when it happened
	gaveUp        bool      // restart attempts exhausted
	restartTimer  *time.Timer
	nextRestartAt time.Time
	policy        func() RestartPolicy
	memLimit      func() string // GOMEMLIMIT for the Caddy process ("" = none)
	hookMu        sync.Mutex
	preStart      func() error
	configSource  func() (string, error)

	// Details of the current (or last) Caddy process.
	procBin     string
	procArgs    []string
	procDir     string
	binInfo     *BinaryInfo
	binInfoKey  string
	binInfoBusy bool
}

// BinaryInfo is what a Caddy executable reports about itself.
type BinaryInfo struct {
	Path     string          `json:"path"`
	Size     int64           `json:"size"`
	Modified time.Time       `json:"modified"`
	Version  string          `json:"version"`
	Plugins  []PluginPackage `json:"plugins"` // non-standard modules grouped by Go package
	Error    string          `json:"error,omitempty"`
}

// PluginPackage is a non-standard Go package compiled into Caddy with its module IDs.
type PluginPackage struct {
	Package string   `json:"package"`
	Modules []string `json:"modules"`
}

// ProcessInfo describes how the current Caddy process was launched.
type ProcessInfo struct {
	Running   bool        `json:"running"`
	PID       int         `json:"pid"`
	StartedAt time.Time   `json:"started_at,omitempty"`
	Binary    string      `json:"binary"`
	Args      []string    `json:"args"`
	Command   string      `json:"command"`
	WorkDir   string      `json:"work_dir"`
	Info      *BinaryInfo `json:"info,omitempty"`
	Pending   bool        `json:"info_pending"`
}

// ProcessInfo returns launch details for the current or last Caddy process.
func (s *Supervisor) ProcessInfo() ProcessInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pi := ProcessInfo{Running: s.running, PID: s.pid, Binary: s.procBin, Args: s.procArgs, WorkDir: s.procDir,
		Info: s.binInfo, Pending: s.binInfoBusy}
	if s.running {
		pi.StartedAt = s.startedAt
	}
	if pi.Binary == "" {
		pi.Binary = s.caddyBin
	}
	parts := []string{quoteArg(pi.Binary)}
	for _, a := range pi.Args {
		parts = append(parts, quoteArg(a))
	}
	pi.Command = strings.Join(parts, " ")
	return pi
}

func quoteArg(a string) string {
	if strings.ContainsAny(a, " \t\"") {
		return `"` + a + `"`
	}
	return a
}

// probeBinary runs `caddy version` and `caddy list-modules` once per binary (path+mtime).
func (s *Supervisor) probeBinary(bin string) {
	st, err := os.Stat(bin)
	key := bin
	if err == nil {
		key = fmt.Sprintf("%s|%d|%d", bin, st.Size(), st.ModTime().UnixNano())
	}
	s.mu.Lock()
	if s.binInfoKey == key && s.binInfo != nil {
		s.mu.Unlock()
		return
	}
	s.binInfoBusy = true
	s.mu.Unlock()

	info := &BinaryInfo{Path: bin, Plugins: []PluginPackage{}}
	if err == nil {
		info.Size, info.Modified = st.Size(), st.ModTime()
	}
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, bin, args...)
		c.Env = Env(s.dataDir)
		out, err := c.Output()
		return string(out), err
	}
	if out, err := run("version"); err == nil {
		info.Version = strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
	} else {
		info.Error = "caddy version: " + err.Error()
	}
	if out, err := run("list-modules", "--skip-standard", "--packages"); err == nil {
		byPkg := map[string][]string{}
		var order []string
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) != 2 || strings.HasSuffix(f[0], ":") || strings.HasSuffix(f[1], ":") || !strings.Contains(f[1], "/") {
				continue
			}
			if _, ok := byPkg[f[1]]; !ok {
				order = append(order, f[1])
			}
			byPkg[f[1]] = append(byPkg[f[1]], f[0])
		}
		sort.Strings(order)
		for _, p := range order {
			info.Plugins = append(info.Plugins, PluginPackage{Package: p, Modules: byPkg[p]})
		}
	} else if info.Error == "" {
		info.Error = "caddy list-modules: " + err.Error()
	}

	s.mu.Lock()
	s.binInfo, s.binInfoKey, s.binInfoBusy = info, key, false
	s.mu.Unlock()
}

// RestartPolicy controls automatic restarts after Caddy exits unexpectedly.
type RestartPolicy struct {
	Enabled     bool
	MaxAttempts int // consecutive attempts; 0 = unlimited
	Delay       time.Duration
}

// stableRun is how long Caddy must stay up before the restart counter resets.
const stableRun = 2 * time.Minute

// SetRestartPolicy registers a function that returns the current restart policy.
func (s *Supervisor) SetRestartPolicy(fn func() RestartPolicy) {
	s.mu.Lock()
	s.policy = fn
	s.mu.Unlock()
}

// SupervisorInfo describes crash-recovery state for the dashboard.
type SupervisorInfo struct {
	Restarts      int       `json:"restarts"`
	TotalRestarts int       `json:"total_restarts"`
	LastExit      string    `json:"last_exit,omitempty"`
	LastExitAt    time.Time `json:"last_exit_at,omitempty"`
	GaveUp        bool      `json:"gave_up"`
	NextRestartAt time.Time `json:"next_restart_at,omitempty"`
}

// Info returns crash-recovery state.
func (s *Supervisor) Info() SupervisorInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return SupervisorInfo{Restarts: s.restarts, TotalRestarts: s.totalRestarts, LastExit: s.lastExit,
		LastExitAt: s.lastExitAt, GaveUp: s.gaveUp, NextRestartAt: s.nextRestartAt}
}

// handleUnexpectedExit schedules a restart according to the policy. Called without s.mu held.
func (s *Supervisor) handleUnexpectedExit(reason string, ranFor time.Duration) {
	s.emit("caddy_crash", reason)
	s.mu.Lock()
	s.lastExit = reason
	s.lastExitAt = time.Now()
	if ranFor >= stableRun {
		s.restarts = 0
	}
	var pol RestartPolicy
	if s.policy != nil {
		pol = s.policy()
	}
	if !pol.Enabled {
		s.mu.Unlock()
		s.logBuffer.Add("stderr", "[supervisor] automatic restart is disabled; Caddy stays stopped")
		return
	}
	if pol.MaxAttempts > 0 && s.restarts >= pol.MaxAttempts {
		s.gaveUp = true
		s.mu.Unlock()
		msg := fmt.Sprintf("Caddy crashed %d times in a row; giving up on automatic restarts", pol.MaxAttempts)
		s.logBuffer.Add("stderr", "[supervisor] "+msg)
		s.emit("caddy_gave_up", msg)
		_ = s.db.CreateAuditLog(&models.AuditLog{Username: "system", Action: "caddy_restart_gave_up", Details: msg})
		return
	}
	s.restarts++
	attempt := s.restarts
	delay := pol.Delay
	if delay <= 0 {
		delay = 5 * time.Second
	}
	// Back off a little more on each consecutive attempt (capped at 6x).
	mult := attempt
	if mult > 6 {
		mult = 6
	}
	delay *= time.Duration(mult)
	s.nextRestartAt = time.Now().Add(delay)
	if s.restartTimer != nil {
		s.restartTimer.Stop()
	}
	s.restartTimer = time.AfterFunc(delay, func() {
		s.mu.Lock()
		if s.stopRequested || s.running {
			s.mu.Unlock()
			return
		}
		s.nextRestartAt = time.Time{}
		s.totalRestarts++
		s.mu.Unlock()
		s.logBuffer.Add("stdout", fmt.Sprintf("[supervisor] restarting Caddy (attempt %d)", attempt))
		if err := s.start(false); err != nil {
			s.logBuffer.Add("stderr", fmt.Sprintf("[supervisor] restart failed: %v", err))
			s.handleUnexpectedExit("restart failed: "+err.Error(), 0)
			return
		}
		_ = s.db.CreateAuditLog(&models.AuditLog{Username: "system", Action: "caddy_restart",
			Details: fmt.Sprintf("Caddy restarted automatically after an unexpected exit (attempt %d)", attempt)})
	})
	s.mu.Unlock()
	s.logBuffer.Add("stderr", fmt.Sprintf("[supervisor] Caddy exited unexpectedly; restarting in %s (attempt %d)", delay, attempt))
}

// SetEventHook registers fn to be told about crashes ("caddy_crash", "caddy_gave_up").
func (s *Supervisor) SetEventHook(fn func(kind, detail string)) {
	s.mu.Lock()
	s.eventHook = fn
	s.mu.Unlock()
}

func (s *Supervisor) emit(kind, detail string) {
	s.mu.Lock()
	fn := s.eventHook
	s.mu.Unlock()
	if fn != nil {
		go fn(kind, detail)
	}
}

// NewSupervisor creates a new Supervisor that will manage a Caddy process.
func NewSupervisor(caddyBin, adminAPI, dataDir string, db *database.DB) *Supervisor {
	return &Supervisor{
		caddyBin: caddyBin,
		adminAPI: adminAPI,
		dataDir:  dataDir,
		db:       db,
		logBuffer: &LogBuffer{
			max:  5000,
			subs: make(map[string]chan LogLine),
			file: logfile.New(filepath.Join(dataDir, "logs", "caddy.log")),
		},
		statsTracker: NewSiteStatsTracker(),
	}
}

// SetFileLog turns writing Caddy's log to logs/caddy.log in the data folder on or off.
func (s *Supervisor) SetFileLog(on bool) { s.logBuffer.file.SetEnabled(on) }

// LogPath is the file Caddy's log is written to when SetFileLog is on.
func (s *Supervisor) LogPath() string { return s.logBuffer.file.Path }

// SetConfigSource sets where the configuration Caddy runs comes from (the last applied
// Caddyfile, kept in the database). Caddy starts from a bootstrap Caddyfile on disk that
// only opens the admin API; the real configuration is then loaded through the admin API,
// so it (and the secrets in it) is never written to disk.
func (s *Supervisor) SetConfigSource(fn func() (string, error)) {
	s.hookMu.Lock()
	s.configSource = fn
	s.hookMu.Unlock()
}

func (s *Supervisor) source() (string, error) {
	s.hookMu.Lock()
	fn := s.configSource
	s.hookMu.Unlock()
	if fn == nil {
		return "", fmt.Errorf("no configuration source")
	}
	return fn()
}

// SetPreStart registers a check that runs before Caddy starts (including automatic restarts)
// and before a reload. It makes sure the bootstrap Caddyfile on disk is the expected one.
func (s *Supervisor) SetPreStart(fn func() error) {
	s.hookMu.Lock()
	s.preStart = fn
	s.hookMu.Unlock()
}

func (s *Supervisor) preStartHook() func() error {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	return s.preStart
}

// Start launches the Caddy process with the Caddyfile in the data directory.
// It captures both stdout and stderr into the log buffer via background goroutines.
func (s *Supervisor) Start() error {
	return s.start(true)
}

// start launches Caddy and loads the applied configuration into it. manual=true resets
// crash-recovery counters (a person asked for it).
func (s *Supervisor) start(manual bool) error {
	if hook := s.preStartHook(); hook != nil {
		if err := hook(); err != nil {
			return err
		}
	}
	content, err := s.source()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	if err := s.launch(manual); err != nil {
		return err
	}
	if err := s.post(content, true); err != nil {
		s.logBuffer.Add("stderr", "[supervisor] loading the configuration failed: "+err.Error())
		_ = s.Stop()
		return fmt.Errorf("load configuration into Caddy: %w", err)
	}
	return nil
}

// launch starts the Caddy process with the bootstrap Caddyfile.
func (s *Supervisor) launch(manual bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if manual {
		s.restarts = 0
		s.gaveUp = false
		s.nextRestartAt = time.Time{}
		if s.restartTimer != nil {
			s.restartTimer.Stop()
			s.restartTimer = nil
		}
	}
	if s.running {
		return fmt.Errorf("caddy is already running (pid %d)", s.pid)
	}

	caddyfilePath := filepath.Join(s.dataDir, "Caddyfile")
	if _, err := os.Stat(caddyfilePath); os.IsNotExist(err) {
		return fmt.Errorf("bootstrap Caddyfile not found at %s", caddyfilePath)
	}

	args := []string{"run", "--config", caddyfilePath, "--adapter", "caddyfile"}
	cmd := exec.Command(s.caddyBin, args...)
	if err := EnsureHome(s.dataDir); err != nil {
		return err
	}
	cmd.Dir = HomeDir(s.dataDir)
	cmd.Env = Env(s.dataDir)
	if s.memLimit != nil {
		if v := s.memLimit(); v != "" {
			cmd.Env = append(cmd.Env, "GOMEMLIMIT="+v)
		}
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start caddy: %w", err)
	}

	done := make(chan struct{})
	s.cmd = cmd
	s.done = done
	s.stopRequested = false
	s.procBin, s.procArgs, s.procDir = s.caddyBin, args, cmd.Dir
	go s.probeBinary(s.caddyBin)
	s.running = true
	s.pid = cmd.Process.Pid
	s.startedAt = time.Now()
	s.logBuffer.Add("stdout", fmt.Sprintf("[supervisor] started caddy (pid %d)", s.pid))

	// Capture stdout in a background goroutine.
	go s.captureOutput("stdout", stdout)
	// Capture stderr in a background goroutine.
	go s.captureOutput("stderr", stderr)

	// Monitor the process and update state when it exits.
	go func() {
		err := cmd.Wait()
		s.mu.Lock()
		current := s.cmd == cmd
		expected := s.stopRequested
		ranFor := time.Since(s.startedAt)
		if current {
			s.running = false
			s.pid = 0
		}
		s.mu.Unlock()
		if err != nil {
			s.logBuffer.Add("stderr", fmt.Sprintf("[supervisor] caddy exited: %v", err))
			_ = s.db.CreateAuditLog(&models.AuditLog{
				Username: "system",
				Action:   "caddy_exit",
				Details:  fmt.Sprintf("Caddy process exited: %v", err),
			})
		} else {
			s.logBuffer.Add("stdout", "[supervisor] caddy exited cleanly")
		}
		close(done)
		// A non-zero exit that nobody asked for is a crash. (A clean exit 0, e.g. from
		// Caddy's own /stop admin endpoint, is treated as intentional.)
		if current && !expected && err != nil {
			s.handleUnexpectedExit(err.Error(), ranFor)
		}
	}()

	return nil
}

// captureOutput reads from a pipe line-by-line and writes each line into the log buffer.
func (s *Supervisor) captureOutput(stream string, r io.Reader) {
	scanner := bufio.NewScanner(r)
	// Allow long log lines (up to 1 MB).
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		s.logBuffer.Add(stream, line)
		if s.statsTracker != nil {
			s.statsTracker.RecordLogLine(line)
		}
		s.mu.RLock()
		hooks := s.lineHooks
		s.mu.RUnlock()
		for _, h := range hooks {
			h(line)
		}
	}
}

// AddLineHook registers a function that receives every line Caddy writes.
func (s *Supervisor) AddLineHook(fn func(string)) {
	s.mu.Lock()
	s.lineHooks = append(s.lineHooks, fn)
	s.mu.Unlock()
}

// SiteStats returns aggregated per-site traffic statistics.
func (s *Supervisor) SiteStats(hosts []models.Host) []models.SiteStats {
	if s.statsTracker == nil {
		return nil
	}
	return s.statsTracker.Snapshot(hosts)
}

// Stop gracefully stops the Caddy process. On Windows it kills the process;
// on Unix it sends SIGINT and waits for the process to exit (falling back to Kill).
func (s *Supervisor) Stop() error {
	s.mu.Lock()
	s.stopRequested = true
	s.nextRestartAt = time.Time{}
	if s.restartTimer != nil {
		s.restartTimer.Stop()
		s.restartTimer = nil
	}
	if !s.running {
		s.mu.Unlock()
		return fmt.Errorf("caddy is not running")
	}
	if s.cmd == nil || s.cmd.Process == nil {
		s.running = false
		s.mu.Unlock()
		return fmt.Errorf("no process to stop")
	}
	proc := s.cmd.Process
	done := s.done
	s.mu.Unlock()

	if runtime.GOOS == "windows" {
		if err := proc.Kill(); err != nil {
			return fmt.Errorf("kill caddy process: %w", err)
		}
	} else {
		if err := proc.Signal(os.Interrupt); err != nil {
			return fmt.Errorf("send interrupt to caddy: %w", err)
		}
	}

	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = proc.Kill()
			<-done
		}
	}

	return nil
}

// Reload loads the applied configuration into Caddy again through the admin API /load
// endpoint, without a restart.
func (s *Supervisor) Reload() error {
	s.mu.RLock()
	running := s.running
	s.mu.RUnlock()

	if !running {
		return fmt.Errorf("caddy is not running")
	}
	if hook := s.preStartHook(); hook != nil {
		if err := hook(); err != nil {
			return err
		}
	}
	content, err := s.source()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	return s.post(content, true)
}

// post sends Caddyfile content to the admin API /load endpoint. wait retries connection
// errors while a freshly started Caddy opens its admin API.
func (s *Supervisor) post(content string, wait bool) error {
	data := []byte(content)
	var err error
	url := AdminBase(s.adminAPI) + "/load"
	client := AdminClient(s.adminAPI, 2*time.Minute)
	// A freshly started Caddy needs a moment before its admin API listens; retry
	// connection errors for a few seconds instead of failing the first apply.
	deadline := time.Now().Add(adminStartupWait)
	var resp *http.Response
	for {
		req, rerr := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
		if rerr != nil {
			return fmt.Errorf("create reload request: %w", rerr)
		}
		req.Header.Set("Content-Type", "text/caddyfile")
		// Reload even when the config text is unchanged (files it reads may have changed).
		req.Header.Set("Cache-Control", "must-revalidate")
		resp, err = client.Do(req)
		if err == nil || !wait || time.Now().After(deadline) || !s.Status().Running {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("reload request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("reload failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	return nil
}

// adminStartupWait is how long Reload retries while Caddy's admin API comes up.
var adminStartupWait = 10 * time.Second

// Status returns the current state of the Caddy process.
func (s *Supervisor) Status() models.CaddyStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	status := models.CaddyStatus{
		Running: s.running,
		PID:     s.pid,
	}

	if s.running {
		status.StartedAt = s.startedAt
		status.Uptime = formatUptime(time.Since(s.startedAt))
	}

	return status
}

// formatUptime turns a duration into a human-readable string like "2h 15m 30s".
func formatUptime(d time.Duration) string {
	d = d.Round(time.Second)

	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60

	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm %ds", days, hours, minutes, seconds)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm %ds", hours, minutes, seconds)
	}
	if minutes > 0 {
		return fmt.Sprintf("%dm %ds", minutes, seconds)
	}
	return fmt.Sprintf("%ds", seconds)
}

// GetLogs returns the most recent n log lines from the buffer.
func (s *Supervisor) GetLogs(last int) []LogLine {
	return s.logBuffer.Last(last)
}

// Subscribe registers a live log subscription with the given id and returns
// a channel that will receive new log lines as they arrive.
func (s *Supervisor) Subscribe(id string) chan LogLine {
	s.logBuffer.mu.Lock()
	defer s.logBuffer.mu.Unlock()

	ch := make(chan LogLine, 100)
	s.logBuffer.subs[id] = ch
	return ch
}

// Unsubscribe removes and closes the subscription channel for the given id.
func (s *Supervisor) Unsubscribe(id string) {
	s.logBuffer.mu.Lock()
	defer s.logBuffer.mu.Unlock()

	if ch, ok := s.logBuffer.subs[id]; ok {
		close(ch)
		delete(s.logBuffer.subs, id)
	}
}

// AdminAPI returns the Caddy admin API base URL.
func (s *Supervisor) AdminAPI() string {
	return s.adminAPI
}

// CaddyBin returns the Caddy binary currently used by the supervisor.
func (s *Supervisor) CaddyBin() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.caddyBin
}

// SetCaddyBin switches the Caddy binary used for future starts and validation.
func (s *Supervisor) SetCaddyBin(bin string) {
	s.mu.Lock()
	s.caddyBin = bin
	s.mu.Unlock()
}

// Validate adapts and validates Caddyfile content with the configured Caddy binary
// without touching the running instance. It returns Caddy's combined output. The
// content goes to Caddy on its standard input, so it isn't written to disk (Windows,
// which has no /dev/stdin, uses a temporary file that is removed right away).
func (s *Supervisor) Validate(content string) (string, error) {
	path := "/dev/stdin"
	if runtime.GOOS == "windows" {
		tmp, err := os.CreateTemp(s.dataDir, "Caddyfile.validate-*")
		if err != nil {
			return "", fmt.Errorf("create temp file: %w", err)
		}
		path = tmp.Name()
		defer os.Remove(path)
		if _, err := tmp.WriteString(content); err != nil {
			tmp.Close()
			return "", err
		}
		tmp.Close()
	}

	cmd := exec.Command(s.CaddyBin(), "adapt", "--config", path, "--adapter", "caddyfile", "--validate")
	if runtime.GOOS != "windows" {
		cmd.Stdin = strings.NewReader(content)
	}
	if err := EnsureHome(s.dataDir); err != nil {
		return "", err
	}
	cmd.Dir = HomeDir(s.dataDir)
	cmd.Env = Env(s.dataDir)
	var out bytes.Buffer
	cmd.Stdout = io.Discard // adapted JSON is not needed
	cmd.Stderr = &out
	err := cmd.Run()
	return filterValidateOutput(out.String()), err
}

// filterValidateOutput keeps warnings/errors from caddy's JSON log output.
func filterValidateOutput(s string) string {
	var keep []string
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.Contains(t, `"level":"info"`) || strings.Contains(t, `"level":"debug"`) ||
			strings.Contains(t, "Caddyfile input is not formatted") {
			continue
		}
		keep = append(keep, t)
	}
	return strings.Join(keep, "\n")
}

// ReloadContent posts the given Caddyfile content to the admin API /load endpoint.
func (s *Supervisor) ReloadContent(content string) error {
	s.mu.RLock()
	running := s.running
	s.mu.RUnlock()
	if !running {
		return fmt.Errorf("caddy is not running")
	}
	return s.post(content, false)
}

// ResetSiteStats clears the in-memory per-site statistics.
func (s *Supervisor) ResetSiteStats() {
	if s.statsTracker != nil {
		s.statsTracker.Reset()
	}
}
