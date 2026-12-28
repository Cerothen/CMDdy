package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"go.yaml.in/yaml/v3"
)

// Config holds the application configuration.
type Config struct {
	// LoadedFrom is the config file that was read (empty when none was found).
	LoadedFrom   string `yaml:"-"`
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
	DBPath       string `yaml:"db_path"`
	// RequestsDBPath is the request history database (separate from the main database).
	RequestsDBPath string `yaml:"requests_db_path"`
	CaddyBin       string `yaml:"caddy_bin"`
	CaddyAdminAPI  string `yaml:"caddy_admin_api"`
	GoBin          string `yaml:"go_bin"`
	XcaddyBin      string `yaml:"xcaddy_bin"`
	ListenAddr     string `yaml:"listen_addr"`
	// SSHBin / PlinkBin: the SSH client used for the reverse tunnel (empty = search).
	SSHBin string `yaml:"ssh_bin"`
	// StatsAPIPath is no longer used: the statistics answer at /api/stats (kept so old files load).
	// It is turned on, and its token made, in Monitoring & Alerts > Statistics API.
	StatsAPIPath string `yaml:"stats_api_path"`
	PlinkBin     string `yaml:"plink_bin"`
	// HTTPPort / HTTPSPort: the installation's default primary Caddy ports, used when
	// Settings > Caddy leaves them at 0 (e.g. 10080/10443 on OPNsense).
	// TLSCertFile / TLSKeyFile: serve the web UI over HTTPS with this certificate (PEM).
	// Without them the web UI uses a certificate from CMDdy's own local CA (ui_tls: auto,
	// the default); ui_tls: off serves plain HTTP (e.g. behind a TLS-terminating proxy).
	UITLS       string `yaml:"ui_tls"`
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
	HTTPPort    int    `yaml:"http_port"`
	HTTPSPort   int    `yaml:"https_port"`
	// Installed is no longer written: first-run setup state is kept in the database
	// (config.yaml is not always writable). An old "installed: true" is still read once
	// to carry the state over.
	Installed *bool `yaml:"installed"`
	// CentralLogs sends CMDdy's own log to <datadir>/logs/cmddy/cmddy.log instead of the
	// console or system service log, so every log is under <datadir>/logs.
	CentralLogs bool `yaml:"central_logs"`
}

// GetExecutableDir returns the directory of the running executable.
func GetExecutableDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

// DefaultDataDir returns the default data directory (next to the executable).
func DefaultDataDir() string {
	return filepath.Join(GetExecutableDir(), "data")
}

// Load searches for config.yaml in priority order and loads it.
func Load(configPath, dataDir string) (*Config, error) {
	cfg := &Config{}

	if configPath != "" {
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, fmt.Errorf("read config %s: %w", configPath, err)
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("error parsing %s: %w", configPath, err)
		}
		cfg.LoadedFrom = configPath
		applyDefaults(cfg, dataDir)
		return cfg, nil
	}

	candidates := buildCandidates("", dataDir)
	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("error parsing %s: %w", path, err)
		}
		cfg.LoadedFrom = path
		break
	}

	applyDefaults(cfg, dataDir)
	return cfg, nil
}

func buildCandidates(configPath, dataDir string) []string {
	var candidates []string

	// 1. Explicit --config flag
	if configPath != "" {
		candidates = append(candidates, configPath)
	}

	// 2. <dataDir>/config.yaml
	if dataDir != "" {
		candidates = append(candidates, filepath.Join(dataDir, "config.yaml"))
	}

	// 3. <executableDir>/config.yaml
	candidates = append(candidates, filepath.Join(GetExecutableDir(), "config.yaml"))

	// 4. OS system fallback
	if runtime.GOOS == "windows" {
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		candidates = append(candidates, filepath.Join(programData, "cmddy", "config.yaml"),
			filepath.Join(programData, "caddy-commander", "config.yaml")) // before the rename
	} else {
		candidates = append(candidates, "/etc/cmddy/config.yaml", "/usr/local/etc/cmddy/config.yaml",
			"/etc/caddy-commander/config.yaml") // before the rename
	}

	return candidates
}

// LegacyDBName is the database file name from before the rename to CMDdy.
const LegacyDBName = "caddy-commander.db"

// dbFile is the default database in dir: cmddy.db. A database from before the rename
// (LegacyDBName, with its -wal and -shm files) is renamed to cmddy.db once, before it is
// opened; nothing is deleted. If the rename fails the old file is used in place.
func dbFile(dir string) string {
	p := filepath.Join(dir, "cmddy.db")
	old := filepath.Join(dir, LegacyDBName)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if _, err := os.Stat(old); err != nil {
		return p
	}
	if err := os.Rename(old, p); err != nil {
		return old
	}
	for _, sfx := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(old + sfx); err == nil {
			if err := os.Rename(old+sfx, p+sfx); err != nil {
				// Put the main file back so it is never separated from its WAL.
				_ = os.Rename(p, old)
				return old
			}
		}
	}
	return p
}

func applyDefaults(cfg *Config, dataDir string) {
	if cfg.CaddyBin == "" {
		cfg.CaddyBin = "caddy"
	}
	if cfg.CaddyAdminAPI == "" {
		cfg.CaddyAdminAPI = "http://localhost:2019"
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8443"
	}
	if cfg.GoBin == "" {
		cfg.GoBin = "go"
	}
	if cfg.XcaddyBin == "" {
		cfg.XcaddyBin = "xcaddy"
	}
	if cfg.DBPath == "" && dataDir != "" {
		cfg.DBPath = dbFile(dataDir)
	}
	if cfg.DBPath == "" {
		cfg.DBPath = dbFile(DefaultDataDir())
	}
	if cfg.RequestsDBPath == "" {
		cfg.RequestsDBPath = filepath.Join(filepath.Dir(cfg.DBPath), "requests.db")
		if dataDir != "" {
			cfg.RequestsDBPath = filepath.Join(dataDir, "requests.db")
		}
	} else if !filepath.IsAbs(cfg.RequestsDBPath) && dataDir != "" {
		cfg.RequestsDBPath = filepath.Join(dataDir, cfg.RequestsDBPath)
	}
}

// ResolveBinaries turns relative binary paths that contain a directory component
// (e.g. "./caddy.exe") into absolute paths. They resolve against the directory of
// the config file when the binary exists there, else the data directory, else the
// executable directory. Bare names such as "caddy" are left for PATH lookup.
func ResolveBinaries(cfg *Config, configDir, dataDir string) {
	resolve := func(p string) string {
		if p == "" || filepath.IsAbs(p) || !containsSeparator(p) {
			return p
		}
		for _, base := range []string{configDir, dataDir, GetExecutableDir()} {
			if base == "" {
				continue
			}
			cand := filepath.Join(base, p)
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
		if dataDir != "" {
			return filepath.Join(dataDir, p)
		}
		return p
	}
	cfg.CaddyBin = resolve(cfg.CaddyBin)
	cfg.GoBin = resolve(cfg.GoBin)
	cfg.XcaddyBin = resolve(cfg.XcaddyBin)
	cfg.SSHBin = resolve(cfg.SSHBin)
	cfg.PlinkBin = resolve(cfg.PlinkBin)
}

func containsSeparator(p string) bool {
	for _, c := range p {
		if c == '/' || c == '\\' {
			return true
		}
	}
	return false
}
