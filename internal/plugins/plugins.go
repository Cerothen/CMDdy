package plugins

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Capabilities describes optional plugin features detected in the Caddy binary.
type Capabilities struct {
	GeoIP bool `json:"geoip"`
	L4    bool `json:"l4"`
	// Fail2Ban is the http.matchers.fail2ban matcher (github.com/Javex/caddy-fail2ban).
	Fail2Ban bool `json:"fail2ban"`
	// CrowdSec is the crowdsec app plus its HTTP handler (github.com/hslatman/caddy-crowdsec-bouncer/http).
	CrowdSec bool `json:"crowdsec"`
	// CrowdSecL4 is the layer4.matchers.crowdsec matcher (.../caddy-crowdsec-bouncer/layer4).
	CrowdSecL4 bool `json:"crowdsec_l4"`
	// AppSec is the CrowdSec AppSec handler (.../caddy-crowdsec-bouncer/appsec).
	AppSec bool `json:"appsec"`
	// Security is github.com/greenpau/caddy-security (security app, authenticate/authorize).
	Security bool `json:"security"`
	// RateLimit is github.com/mholt/caddy-ratelimit (http.handlers.rate_limit).
	RateLimit bool `json:"ratelimit"`
	// RemoteHost is github.com/muety/caddy-remote-host (http.matchers.remote_host).
	RemoteHost bool `json:"remote_host"`
	// WAF is github.com/corazawaf/coraza-caddy/v2 (http.handlers.waf, coraza_waf).
	WAF bool `json:"waf"`
	// ClientRevocation is github.com/gr33nbl00d/caddy-revocation-validator (tls.client_auth.verifier.revocation).
	ClientRevocation bool `json:"client_revocation"`
}

// Manager handles Caddy module inspection, plugin dependencies, and xcaddy builds.
type Manager struct {
	mu        sync.Mutex
	modCache  []string
	capExpiry time.Time
	db        *database.DB
	goBin     string
	xcaddyBin string
	caddyBin  string
	dataDir   string
	// busy is set while a build or a build-file cleanup runs; only one may run at a time.
	busy atomic.Bool
	// cancelBuild stops the running build (nil when none runs); guarded by mu.
	cancelBuild context.CancelFunc
	// agentMu runs one port agent build at a time; agentSrc is the agent's source.
	agentMu   sync.Mutex
	agentSrc  fs.FS
	agentHash string
}

// New creates a new plugins Manager.
func New(db *database.DB, goBin, xcaddyBin, caddyBin, dataDir string) *Manager {
	return &Manager{
		db:        db,
		goBin:     goBin,
		xcaddyBin: xcaddyBin,
		caddyBin:  caddyBin,
		dataDir:   dataDir,
	}
}

// ListModules executes `caddy list-modules` and parses all installed module names.
func (m *Manager) ListModules() ([]string, error) {
	m.mu.Lock()
	if m.modCache != nil && time.Now().Before(m.capExpiry) {
		mods := m.modCache
		m.mu.Unlock()
		return mods, nil
	}
	bin := m.caddyBin
	m.mu.Unlock()

	cmd := exec.Command(bin, "list-modules")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("run %s list-modules: %w (%s)", m.caddyBin, err, strings.TrimSpace(stderr.String()))
	}

	mods := ParseModulesOutput(stdout.String())
	m.mu.Lock()
	m.modCache = mods
	m.capExpiry = time.Now().Add(2 * time.Minute)
	m.mu.Unlock()
	return mods, nil
}

// CaddyBin returns the Caddy binary inspected by the manager.
func (m *Manager) CaddyBin() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.caddyBin
}

// SetCaddyBin switches the inspected Caddy binary and clears the module cache.
func (m *Manager) SetCaddyBin(bin string) {
	m.mu.Lock()
	m.caddyBin = bin
	m.modCache = nil
	m.mu.Unlock()
}

// InvalidateCache forces the next module inspection to re-run `caddy list-modules`.
func (m *Manager) InvalidateCache() {
	m.mu.Lock()
	m.modCache = nil
	m.mu.Unlock()
}

// ParseModulesOutput extracts module IDs from `caddy list-modules` stdout.
func ParseModulesOutput(output string) []string {
	var modules []string
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "===") {
			continue
		}
		if strings.HasSuffix(trimmed, ":") || strings.Contains(trimmed, " modules:") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 {
			modules = append(modules, fields[0])
		}
	}
	return modules
}

// DetectCapabilities inspects `caddy list-modules` for GeoIP and caddy-l4 support.
func (m *Manager) DetectCapabilities() (Capabilities, error) {
	modules, err := m.ListModules()
	if err != nil {
		return Capabilities{}, err
	}
	return DetectCapabilitiesFromModules(modules), nil
}

// DetectCapabilitiesFromModules checks a list of Caddy module names for GeoIP and L4 plugins.
func DetectCapabilitiesFromModules(modules []string) Capabilities {
	var caps Capabilities
	for _, mod := range modules {
		lower := strings.ToLower(mod)
		if strings.Contains(lower, "geoip") || strings.Contains(lower, "maxmind_geolocation") || strings.Contains(lower, "maxmind") {
			caps.GeoIP = true
		}
		if lower == "layer4" || strings.HasPrefix(lower, "layer4.") {
			caps.L4 = true
		}
		switch lower {
		case "http.matchers.fail2ban":
			caps.Fail2Ban = true
		case "http.handlers.crowdsec":
			caps.CrowdSec = true
		case "layer4.matchers.crowdsec":
			caps.CrowdSecL4 = true
		case "http.handlers.appsec":
			caps.AppSec = true
		case "http.handlers.authenticator", "http.authentication.providers.authorizer":
			caps.Security = true
		case "http.handlers.rate_limit":
			caps.RateLimit = true
		case "http.matchers.remote_host":
			caps.RemoteHost = true
		case "http.handlers.waf":
			caps.WAF = true
		case "tls.client_auth.verifier.revocation":
			caps.ClientRevocation = true
		}
	}
	return caps
}

// HasGeoIPSupport inspects `caddy list-modules` to detect GeoIP module support.
func (m *Manager) HasGeoIPSupport() (bool, error) {
	caps, err := m.DetectCapabilities()
	if err != nil {
		return false, err
	}
	return caps.GeoIP, nil
}

// HasL4Support inspects `caddy list-modules` to detect caddy-l4 module support.
func (m *Manager) HasL4Support() (bool, error) {
	caps, err := m.DetectCapabilities()
	if err != nil {
		return false, err
	}
	return caps.L4, nil
}

// ErrInvalid marks a plugin request that is wrong (not a server fault).
var ErrInvalid = errors.New("invalid plugin")

// AddPlugin saves a new plugin dependency in the database.
func (m *Manager) AddPlugin(modulePath, version string) error {
	modulePath = strings.TrimSpace(modulePath)
	version = strings.TrimSpace(version)
	if modulePath == "" {
		return fmt.Errorf("%w: module_path is required", ErrInvalid)
	}
	if at := strings.LastIndex(modulePath, "@"); at > 0 && version == "" {
		modulePath, version = modulePath[:at], modulePath[at+1:]
	}
	if err := ValidateModule(modulePath, version); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	p := &models.CaddyPlugin{
		ModulePath: modulePath,
		Version:    strings.TrimSpace(version),
		Enabled:    true,
	}
	_, err := m.db.CreatePlugin(p)
	return err
}

var (
	modulePathRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9-]+)+(/[A-Za-z0-9][A-Za-z0-9._~+-]*)*$`)
	moduleVerRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)

// ValidateModule accepts a Go module path (host.tld/owner/repo...) and an
// optional version (v1.2.3, a branch or a commit). Anything else, such as a
// flag ("-..."), a local replacement ("=../dir"), spaces or "..", is refused so a
// stored plugin can only ever become "--with path@version" for xcaddy.
func ValidateModule(path, version string) error {
	if len(path) > 200 || !modulePathRe.MatchString(path) || strings.Contains(path, "..") {
		return fmt.Errorf("%q is not a Go module path (expected something like github.com/owner/repo)", path)
	}
	if version != "" && (len(version) > 100 || !moduleVerRe.MatchString(version) || strings.Contains(version, "..")) {
		return fmt.Errorf("%q is not a module version (expected v1.2.3, a branch or a commit)", version)
	}
	return nil
}

// RemovePlugin deletes a plugin dependency by ID.
func (m *Manager) RemovePlugin(id int64) error {
	return m.db.DeletePlugin(id)
}

// ListPlugins returns all configured plugin dependencies from the database.
func (m *Manager) ListPlugins() ([]models.CaddyPlugin, error) {
	return m.db.ListPlugins()
}
