package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	_ "modernc.org/sqlite"
)

// DB wraps a sql.DB connection to SQLite.
type DB struct {
	conn *sql.DB
	path string
	key  []byte // AES-256 key for secrets at rest (see secrets.go)
}

// Path is the database file.
func (db *DB) Path() string { return db.path }

// New opens the SQLite database and runs migrations.
func New(dbPath string) (*DB, error) {
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	conn.SetMaxOpenConns(1)

	key, err := loadOrCreateKey(dbPath)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("secret key: %w", err)
	}
	db := &DB{conn: conn, path: dbPath, key: key}
	existed, version, err := db.schemaState()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read database schema: %w", err)
	}
	if existed && version < SchemaVersion {
		bak, err := db.backupBeforeMigrate(SchemaVersion)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("back up database before upgrading it: %w", err)
		}
		if bak != "" {
			log.Printf("database schema v%d will be upgraded to v%d; backup: %s", version, SchemaVersion, bak)
		}
	}
	if err := db.migrate(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	if err := db.MigrateRouteForwardAuth(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("migrate route access: %w", err)
	}
	if err := db.upgradeSchema(version, !existed); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upgrade database schema: %w", err)
	}
	return db, nil
}

// Close closes the database connection.
func (db *DB) Close() error {
	return db.conn.Close()
}

func (db *DB) migrate() error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'viewer',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS user_totp (
			username TEXT PRIMARY KEY,
			secret TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 0,
			recovery TEXT NOT NULL DEFAULT '',
			last_step INTEGER NOT NULL DEFAULT 0,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			name TEXT NOT NULL,
			prefix TEXT NOT NULL,
			hash TEXT UNIQUE NOT NULL,
			scopes TEXT NOT NULL DEFAULT '{}',
			admin INTEGER NOT NULL DEFAULT 0,
			expires_at DATETIME,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_used_at DATETIME,
			last_used_ip TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS templates (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			variables TEXT NOT NULL DEFAULT '[]',
			body TEXT NOT NULL DEFAULT '{}',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS passkey_users (
			username TEXT PRIMARY KEY,
			handle BLOB UNIQUE NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS passkeys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			name TEXT NOT NULL,
			rp_id TEXT NOT NULL,
			cred_id BLOB UNIQUE NOT NULL,
			credential TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_used_at DATETIME
		)`,
		`CREATE TABLE IF NOT EXISTS user_permissions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			tag TEXT NOT NULL,
			permission TEXT NOT NULL DEFAULT 'view',
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			username TEXT NOT NULL,
			role TEXT NOT NULL,
			expires_at DATETIME NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS hosts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			hostnames TEXT NOT NULL DEFAULT '',
			type TEXT NOT NULL DEFAULT 'reverse_proxy',
			enabled INTEGER NOT NULL DEFAULT 1,
			pending INTEGER NOT NULL DEFAULT 1,
			color TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			security_tag TEXT NOT NULL DEFAULT '',
			port_80 INTEGER NOT NULL DEFAULT 1,
			port_443 INTEGER NOT NULL DEFAULT 1,
			custom_ports TEXT NOT NULL DEFAULT '',
			force_https INTEGER NOT NULL DEFAULT 0,
			dest_scheme TEXT NOT NULL DEFAULT 'http',
			dest_host TEXT NOT NULL DEFAULT '',
			dest_port TEXT NOT NULL DEFAULT '',
			strip_prefix TEXT NOT NULL DEFAULT '',
			prepend_prefix TEXT NOT NULL DEFAULT '',
			websocket INTEGER NOT NULL DEFAULT 0,
			proxy_headers TEXT NOT NULL DEFAULT '{}',
			root_dir TEXT NOT NULL DEFAULT '',
			browse_enabled INTEGER NOT NULL DEFAULT 0,
			custom_config TEXT NOT NULL DEFAULT '',
			tls_mode TEXT NOT NULL DEFAULT '',
			tls_protocols TEXT NOT NULL DEFAULT '',
			hsts_enabled INTEGER NOT NULL DEFAULT 0,
			forward_auth_id INTEGER,
			auth_bypass_paths TEXT NOT NULL DEFAULT '',
			basic_auth_group_id INTEGER,
			lan_only INTEGER NOT NULL DEFAULT 0,
			ip_match_type TEXT NOT NULL DEFAULT '',
			ip_match_not INTEGER NOT NULL DEFAULT 0,
			ip_match_values TEXT NOT NULL DEFAULT '',
			geoip_mode TEXT NOT NULL DEFAULT '',
			geoip_countries TEXT NOT NULL DEFAULT '',
			l4_protocol TEXT NOT NULL DEFAULT 'tcp',
			l4_matcher TEXT NOT NULL DEFAULT 'any',
			l4_sni TEXT NOT NULL DEFAULT '',
			l4_alpn TEXT NOT NULL DEFAULT '',
			l4_regex_pattern TEXT NOT NULL DEFAULT '',
			l4_regex_count INTEGER NOT NULL DEFAULT 0,
			l4_proxy_protocol TEXT NOT NULL DEFAULT '',
			sort_order INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS routes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id INTEGER NOT NULL,
			path_matcher TEXT NOT NULL DEFAULT '',
			type TEXT NOT NULL DEFAULT 'reverse_proxy',
			dest_scheme TEXT NOT NULL DEFAULT 'http',
			dest_host TEXT NOT NULL DEFAULT '',
			dest_port TEXT NOT NULL DEFAULT '',
			strip_prefix TEXT NOT NULL DEFAULT '',
			prepend_prefix TEXT NOT NULL DEFAULT '',
			websocket INTEGER NOT NULL DEFAULT 0,
			proxy_headers TEXT NOT NULL DEFAULT '{}',
			root_dir TEXT NOT NULL DEFAULT '',
			browse_enabled INTEGER NOT NULL DEFAULT 0,
			custom_config TEXT NOT NULL DEFAULT '',
			forward_auth_id INTEGER,
			auth_bypass_paths TEXT NOT NULL DEFAULT '',
			l4_protocol TEXT NOT NULL DEFAULT 'tcp',
			l4_matcher TEXT NOT NULL DEFAULT 'any',
			l4_sni TEXT NOT NULL DEFAULT '',
			l4_alpn TEXT NOT NULL DEFAULT '',
			l4_regex_pattern TEXT NOT NULL DEFAULT '',
			l4_regex_count INTEGER NOT NULL DEFAULT 0,
			l4_proxy_protocol TEXT NOT NULL DEFAULT '',
			sort_order INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS custom_blocks (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id INTEGER NOT NULL,
			route_id INTEGER,
			anchor_ref TEXT NOT NULL,
			line_index INTEGER NOT NULL DEFAULT 0,
			content TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS forward_auth_providers (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			url TEXT NOT NULL,
			auth_path TEXT NOT NULL DEFAULT '/api/verify',
			trust_headers TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS basic_auth_groups (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT UNIQUE NOT NULL,
			source_type TEXT NOT NULL DEFAULT 'inline',
			file_name TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS basic_auth_users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			group_id INTEGER NOT NULL,
			username TEXT NOT NULL,
			password_hash TEXT NOT NULL,
			FOREIGN KEY (group_id) REFERENCES basic_auth_groups(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS tls_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			acme_email TEXT NOT NULL DEFAULT '',
			cert_authority TEXT NOT NULL DEFAULT 'production',
			dns_provider TEXT NOT NULL DEFAULT '',
			dns_credentials TEXT NOT NULL DEFAULT ''
		)`,
		`INSERT OR IGNORE INTO tls_config (id, acme_email, cert_authority, dns_provider, dns_credentials) VALUES (1, '', 'production', '', '')`,
		`CREATE TABLE IF NOT EXISTS global_settings (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			global_force_https INTEGER NOT NULL DEFAULT 0,
			unknown_host_action TEXT NOT NULL DEFAULT 'none',
			unknown_host_redirect_url TEXT NOT NULL DEFAULT '',
			unknown_host_html TEXT NOT NULL DEFAULT '',
			pending_reload INTEGER NOT NULL DEFAULT 0
		)`,
		`INSERT OR IGNORE INTO global_settings (id, global_force_https, unknown_host_action, unknown_host_redirect_url, unknown_host_html, pending_reload) VALUES (1, 0, 'none', '', '', 0)`,
		errorPagesTable,
		// app_state: installation state that is not part of a config snapshot (so a
		// restore never changes it), such as whether first-run setup is complete.
		`CREATE TABLE IF NOT EXISTS app_state (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL DEFAULT ''
		)`,
		// host_applied: each host and its routes as last applied (encrypted JSON), so a
		// host with unapplied changes can be reverted on its own.
		`CREATE TABLE IF NOT EXISTS host_applied (
			host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
			data TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS caddy_plugins (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			module_path TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS custom_certs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			cert_file TEXT NOT NULL DEFAULT '',
			key_file TEXT NOT NULL DEFAULT '',
			subject TEXT NOT NULL DEFAULT '',
			names TEXT NOT NULL DEFAULT '',
			issuer TEXT NOT NULL DEFAULT '',
			not_before DATETIME,
			not_after DATETIME,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS dns_providers (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			provider TEXT NOT NULL,
			credentials TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS wildcard_certs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain TEXT NOT NULL UNIQUE,
			enabled INTEGER NOT NULL DEFAULT 1,
			notes TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS bans (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ip TEXT NOT NULL,
			host_id INTEGER NOT NULL DEFAULT 0,
			reason TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'auto',
			failures INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			expires_at DATETIME,
			unbanned_at DATETIME,
			unbanned_by TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_bans_ip ON bans(ip)`,
		`CREATE TABLE IF NOT EXISTS host_stats (
			host_id INTEGER NOT NULL,
			res TEXT NOT NULL,
			ts INTEGER NOT NULL,
			requests INTEGER NOT NULL DEFAULT 0,
			s2xx INTEGER NOT NULL DEFAULT 0,
			s3xx INTEGER NOT NULL DEFAULT 0,
			s4xx INTEGER NOT NULL DEFAULT 0,
			s5xx INTEGER NOT NULL DEFAULT 0,
			dropped INTEGER NOT NULL DEFAULT 0,
			bytes_out INTEGER NOT NULL DEFAULT 0,
			bytes_in INTEGER NOT NULL DEFAULT 0,
			dur_sum_ms REAL NOT NULL DEFAULT 0,
			dur_max_ms REAL NOT NULL DEFAULT 0,
			hc_ok INTEGER NOT NULL DEFAULT 0,
			hc_fail INTEGER NOT NULL DEFAULT 0,
			hc_ms_sum REAL NOT NULL DEFAULT 0,
			down_reqs INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (host_id, res, ts)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_host_stats_ts ON host_stats(ts)`,
		`CREATE TABLE IF NOT EXISTS health_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id INTEGER NOT NULL,
			ts INTEGER NOT NULL,
			state TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_health_events_host ON health_events(host_id, ts)`,
		`CREATE TABLE IF NOT EXISTS user_access (
			user_id INTEGER PRIMARY KEY,
			features TEXT NOT NULL DEFAULT '{}',
			flags TEXT NOT NULL DEFAULT '[]',
			groups_json TEXT NOT NULL DEFAULT '[]',
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS user_groups (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			features TEXT NOT NULL DEFAULT '{}',
			flags TEXT NOT NULL DEFAULT '[]',
			tags TEXT NOT NULL DEFAULT '[]'
		)`,
		`CREATE TABLE IF NOT EXISTS access_lists (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			rules TEXT NOT NULL DEFAULT '[]',
			default_action TEXT NOT NULL DEFAULT 'allow',
			deny_action TEXT NOT NULL DEFAULT '403',
			use_client_ip INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS waf_exclusions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id INTEGER NOT NULL DEFAULT 0,
			rule_id INTEGER NOT NULL,
			path TEXT NOT NULL DEFAULT '',
			variable TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER,
			username TEXT NOT NULL DEFAULT 'system',
			action TEXT NOT NULL,
			details TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
	}

	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("exec migration: %w", err)
		}
	}

	// Incremental column migrations for pre-existing databases
	hostCols := []struct{ name, def string }{
		{"pending", "INTEGER NOT NULL DEFAULT 1"},
		{"color", "TEXT NOT NULL DEFAULT ''"},
		{"notes", "TEXT NOT NULL DEFAULT ''"},
		{"security_tag", "TEXT NOT NULL DEFAULT ''"},
		{"force_https", "INTEGER NOT NULL DEFAULT 0"},
		{"proxy_headers", "TEXT NOT NULL DEFAULT '{}'"},
		{"tls_protocols", "TEXT NOT NULL DEFAULT ''"},
		{"hsts_enabled", "INTEGER NOT NULL DEFAULT 0"},
		{"basic_auth_group_id", "INTEGER"},
		{"lan_only", "INTEGER NOT NULL DEFAULT 0"},
		{"ip_match_type", "TEXT NOT NULL DEFAULT ''"},
		{"ip_match_not", "INTEGER NOT NULL DEFAULT 0"},
		{"ip_match_values", "TEXT NOT NULL DEFAULT ''"},
		{"l4_protocol", "TEXT NOT NULL DEFAULT 'tcp'"},
		{"l4_matcher", "TEXT NOT NULL DEFAULT 'any'"},
		{"l4_sni", "TEXT NOT NULL DEFAULT ''"},
		{"l4_alpn", "TEXT NOT NULL DEFAULT ''"},
		{"l4_regex_pattern", "TEXT NOT NULL DEFAULT ''"},
		{"l4_regex_count", "INTEGER NOT NULL DEFAULT 0"},
		{"l4_proxy_protocol", "TEXT NOT NULL DEFAULT ''"},
		{"tls_cert_file", "TEXT NOT NULL DEFAULT ''"},
		{"tls_key_file", "TEXT NOT NULL DEFAULT ''"},
		{"fail2ban_enabled", "INTEGER NOT NULL DEFAULT 0"}, // before schema v20; replaced by fail2ban_mode
		{"fail2ban_mode", "TEXT NOT NULL DEFAULT ''"},
		{"fail2ban_file", "TEXT NOT NULL DEFAULT ''"},
		{"crowdsec_enabled", "INTEGER NOT NULL DEFAULT 0"}, // before schema v21; replaced by crowdsec_mode
		{"crowdsec_mode", "TEXT NOT NULL DEFAULT ''"},
		{"appsec_mode", "TEXT NOT NULL DEFAULT ''"},
		{"threat_config", "TEXT NOT NULL DEFAULT '{}'"},
		{"health_config", "TEXT NOT NULL DEFAULT '{}'"},
		{"access_list_id", "INTEGER"},
		{"security_policy_id", "INTEGER"},
		{"ratelimit_config", "TEXT NOT NULL DEFAULT '{}'"},
		{"reqlog_config", "TEXT NOT NULL DEFAULT '{}'"},
		{"stats_api_config", "TEXT NOT NULL DEFAULT '{}'"},
		{"maintenance_config", "TEXT NOT NULL DEFAULT '{}'"},
	}
	for _, c := range hostCols {
		if err := addColumnIfMissing(tx, "hosts", c.name, c.def); err != nil {
			return err
		}
	}

	routeCols := []struct{ name, def string }{
		{"proxy_headers", "TEXT NOT NULL DEFAULT '{}'"},
		{"l4_protocol", "TEXT NOT NULL DEFAULT 'tcp'"},
		{"l4_matcher", "TEXT NOT NULL DEFAULT 'any'"},
		{"l4_sni", "TEXT NOT NULL DEFAULT ''"},
		{"l4_alpn", "TEXT NOT NULL DEFAULT ''"},
		{"l4_regex_pattern", "TEXT NOT NULL DEFAULT ''"},
		{"l4_regex_count", "INTEGER NOT NULL DEFAULT 0"},
		{"l4_proxy_protocol", "TEXT NOT NULL DEFAULT ''"},
		{"disabled", "INTEGER NOT NULL DEFAULT 0"},
		{"access_override", "INTEGER NOT NULL DEFAULT 0"},
		{"access", "TEXT NOT NULL DEFAULT '{}'"},
		{"notes", "TEXT NOT NULL DEFAULT ''"},
		{"endpoints_config", "TEXT NOT NULL DEFAULT ''"},
		{"health_config", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, c := range routeCols {
		if err := addColumnIfMissing(tx, "routes", c.name, c.def); err != nil {
			return err
		}
	}

	for _, c := range [][2]string{
		{"auto_start_caddy", "INTEGER NOT NULL DEFAULT 1"},
		{"auto_restart_caddy", "INTEGER NOT NULL DEFAULT 1"},
		{"restart_max_attempts", "INTEGER NOT NULL DEFAULT 5"},
		{"restart_delay_seconds", "INTEGER NOT NULL DEFAULT 5"},
		{"caddy_binary", "TEXT NOT NULL DEFAULT ''"},
		{"caddy_log_file", "INTEGER NOT NULL DEFAULT 0"}, // before schema v29; replaced by caddy_app_log and caddy_access_log
		{"caddy_app_log", "TEXT NOT NULL DEFAULT 'off'"},
		{"caddy_access_log", "TEXT NOT NULL DEFAULT 'off'"},
		{"cmddy_log", "TEXT NOT NULL DEFAULT ''"},
		{"caddy_mem_limit", "TEXT NOT NULL DEFAULT ''"},
		{"fail2ban_file", "TEXT NOT NULL DEFAULT ''"},
		{"fail2ban_all_hosts", "INTEGER NOT NULL DEFAULT 0"},
		{"crowdsec_all_hosts", "INTEGER NOT NULL DEFAULT 0"},
		{"crowdsec_api_url", "TEXT NOT NULL DEFAULT ''"},
		{"crowdsec_api_key", "TEXT NOT NULL DEFAULT ''"},
		{"crowdsec_ticker_interval", "TEXT NOT NULL DEFAULT ''"},
		{"appsec_all_hosts", "INTEGER NOT NULL DEFAULT 0"},
		{"appsec_url", "TEXT NOT NULL DEFAULT ''"},
		{"appsec_fail_open", "INTEGER NOT NULL DEFAULT 0"},
		{"storage_dir", "TEXT NOT NULL DEFAULT ''"},
		{"threat_settings", "TEXT NOT NULL DEFAULT ''"},
		{"health_settings", "TEXT NOT NULL DEFAULT ''"},
		{"stats_settings", "TEXT NOT NULL DEFAULT ''"},
		{"notify_settings", "TEXT NOT NULL DEFAULT ''"},
		{"ratelimit_settings", "TEXT NOT NULL DEFAULT ''"},
		{"reqlog_settings", "TEXT NOT NULL DEFAULT ''"},
		{"security_config", "TEXT NOT NULL DEFAULT ''"},
		{"tunnel_settings", "TEXT NOT NULL DEFAULT ''"},
		{"stats_api_settings", "TEXT NOT NULL DEFAULT ''"},
		{"status_page_settings", "TEXT NOT NULL DEFAULT ''"},
		{"sso_settings", "TEXT NOT NULL DEFAULT ''"},
		{"waf_settings", "TEXT NOT NULL DEFAULT ''"},
		{"update_settings", "TEXT NOT NULL DEFAULT ''"},
		{"site_list_settings", "TEXT NOT NULL DEFAULT ''"},
		{"admin_theme", "TEXT NOT NULL DEFAULT ''"},    // theme of the config.yaml admin (user id 0)
		{"admin_language", "TEXT NOT NULL DEFAULT ''"}, // language of the config.yaml admin (user id 0)
	} {
		if err := addColumnIfMissing(tx, "global_settings", c[0], c[1]); err != nil {
			return err
		}
	}
	if err := addColumnIfMissing(tx, "hosts", "waf_config", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "hosts", "import_notes", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "hosts", "status_page_config", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "hosts", "endpoints_config", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "routes", "waf", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "routes", "request_log", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "routes", "threat_override", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "routes", "path_regex", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := addRedirectColumns(tx); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "tls_config", "renewal_window_ratio", "REAL NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "tls_config", "dns_provider_id", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// Schema v10 (migrateTLSOnDemand) also adds these; they are needed here because
	// MigrateRouteForwardAuth reads hosts before the numbered migrations run.
	if err := addTLSOnDemandColumns(tx); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "wildcard_certs", "dns_provider_id", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "tls_config", "acme_profile", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "users", "language", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "users", "theme", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "user_permissions", "sections", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "host_stats", "down_reqs", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "host_stats", "ws_reqs", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	for _, c := range [][2]string{
		{"proxy_paths", "TEXT NOT NULL DEFAULT ''"},
		{"health_check", "INTEGER NOT NULL DEFAULT 1"},
		{"preset", "TEXT NOT NULL DEFAULT ''"},
		{"login_redirect", "TEXT NOT NULL DEFAULT ''"},
		{"extra_config", "TEXT NOT NULL DEFAULT ''"},
		{"health_path", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := addColumnIfMissing(tx, "forward_auth_providers", c[0], c[1]); err != nil {
			return err
		}
	}
	for _, c := range []string{"http_port", "https_port"} {
		if err := addColumnIfMissing(tx, "global_settings", c, "INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	for _, c := range []string{"geoip_db_path", "geoip_mode", "geoip_countries", "trusted_proxies"} {
		if err := addColumnIfMissing(tx, "global_settings", c, "TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if err := migrateDNSProviders(tx); err != nil {
		return err
	}

	return tx.Commit()
}

func addColumnIfMissing(tx *sql.Tx, table, col, def string) error {
	rows, err := tx.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return err
	}
	exists := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if strings.EqualFold(name, col) {
			exists = true
		}
	}
	rows.Close()
	if !exists {
		if _, err := tx.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, col, def)); err != nil {
			return err
		}
	}
	return nil
}

// ========== Users & Permissions ==========

// GetUserTheme returns the colour theme the user picked ("" = not chosen yet).
func (db *DB) GetUserTheme(id int64) string {
	var t string
	if id == 0 { // the config.yaml admin has no users row
		_ = db.conn.QueryRow(`SELECT admin_theme FROM global_settings WHERE id = 1`).Scan(&t)
		return t
	}
	_ = db.conn.QueryRow(`SELECT theme FROM users WHERE id = ?`, id).Scan(&t)
	return t
}

// GetUserLanguage returns the user's interface language ("" = not chosen yet).
func (db *DB) GetUserLanguage(id int64) string {
	var l string
	if id == 0 {
		_ = db.conn.QueryRow(`SELECT admin_language FROM global_settings WHERE id = 1`).Scan(&l)
		return l
	}
	_ = db.conn.QueryRow(`SELECT language FROM users WHERE id = ?`, id).Scan(&l)
	return l
}

// SetUserLanguage saves the user's interface language.
func (db *DB) SetUserLanguage(id int64, lang string) error {
	if id == 0 {
		_, err := db.conn.Exec(`UPDATE global_settings SET admin_language = ? WHERE id = 1`, lang)
		return err
	}
	_, err := db.conn.Exec(`UPDATE users SET language = ? WHERE id = ?`, lang, id)
	return err
}

// SetUserTheme saves the user's colour theme.
func (db *DB) SetUserTheme(id int64, theme string) error {
	if id == 0 {
		_, err := db.conn.Exec(`UPDATE global_settings SET admin_theme = ? WHERE id = 1`, theme)
		return err
	}
	_, err := db.conn.Exec(`UPDATE users SET theme = ? WHERE id = ?`, theme, id)
	return err
}

func (db *DB) CreateUser(username, passwordHash, role string) (int64, error) {
	res, err := db.conn.Exec(
		`INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)`,
		username, passwordHash, role,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (db *DB) GetUserByUsername(username string) (*models.User, error) {
	u := &models.User{}
	err := db.conn.QueryRow(
		`SELECT id, username, password_hash, role, created_at, updated_at FROM users WHERE username = ?`,
		username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	perms, err := db.GetUserPermissions(u.ID)
	if err == nil {
		u.Permissions = perms
	}
	return u, nil
}

func (db *DB) GetUserByID(id int64) (*models.User, error) {
	u := &models.User{}
	err := db.conn.QueryRow(
		`SELECT id, username, password_hash, role, created_at, updated_at FROM users WHERE id = ?`,
		id,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	perms, err := db.GetUserPermissions(u.ID)
	if err == nil {
		u.Permissions = perms
	}
	return u, nil
}

func (db *DB) ListUsers() ([]models.User, error) {
	rows, err := db.conn.Query(`SELECT id, username, password_hash, role, created_at, updated_at FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []models.User
	for rows.Next() {
		var u models.User
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range users {
		perms, err := db.GetUserPermissions(users[i].ID)
		if err == nil {
			users[i].Permissions = perms
		}
		a := db.GetUserAccess(users[i].ID)
		users[i].Access = &a
	}
	return users, nil
}

func (db *DB) UpdateUser(id int64, username, passwordHash, role string) error {
	if passwordHash != "" {
		_, err := db.conn.Exec(
			`UPDATE users SET username = ?, password_hash = ?, role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
			username, passwordHash, role, id,
		)
		return err
	}
	_, err := db.conn.Exec(
		`UPDATE users SET username = ?, role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		username, role, id,
	)
	return err
}

func (db *DB) DeleteUser(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM users WHERE id = ?`, id)
	return err
}

func (db *DB) GetUserPermissions(userID int64) ([]models.UserPermission, error) {
	rows, err := db.conn.Query(`SELECT id, user_id, tag, permission, sections FROM user_permissions WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []models.UserPermission
	for rows.Next() {
		var p models.UserPermission
		var sec string
		if err := rows.Scan(&p.ID, &p.UserID, &p.Tag, &p.Permission, &sec); err != nil {
			return nil, err
		}
		p.Sections = splitSections(sec)
		perms = append(perms, p)
	}
	return perms, rows.Err()
}

func (db *DB) SetUserPermissions(userID int64, perms []models.UserPermission) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM user_permissions WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, p := range perms {
		tag := strings.TrimSpace(p.Tag)
		perm := strings.ToLower(strings.TrimSpace(p.Permission))
		if tag == "" || (perm != "view" && perm != "edit") {
			continue
		}
		sec := ""
		if perm == "edit" {
			sec = strings.Join(models.NormalizeSections(p.Sections), ",")
		}
		if _, err := tx.Exec(`INSERT INTO user_permissions (user_id, tag, permission, sections) VALUES (?, ?, ?, ?)`, userID, tag, perm, sec); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ========== Sessions ==========

func (db *DB) CreateSession(sess *models.Session) error {
	_, err := db.conn.Exec(
		`INSERT INTO sessions (id, user_id, username, role, expires_at) VALUES (?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.Username, sess.Role, sess.ExpiresAt,
	)
	return err
}

func (db *DB) GetSession(id string) (*models.Session, error) {
	s := &models.Session{}
	err := db.conn.QueryRow(
		`SELECT id, user_id, username, role, expires_at, created_at FROM sessions WHERE id = ? AND expires_at > ?`,
		id, time.Now(),
	).Scan(&s.ID, &s.UserID, &s.Username, &s.Role, &s.ExpiresAt, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (db *DB) DeleteSession(id string) error {
	_, err := db.conn.Exec(`DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// DeleteUserSessions signs a database user out everywhere.
func (db *DB) DeleteUserSessions(userID int64) error {
	if userID == 0 {
		return nil
	}
	_, err := db.conn.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func (db *DB) CleanExpiredSessions() error {
	_, err := db.conn.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, time.Now())
	return err
}

// ========== Hosts ==========

const hostSelectCols = `id, name, hostnames, type, enabled, pending, color, notes, security_tag,
	port_80, port_443, custom_ports, force_https,
	dest_scheme, dest_host, dest_port, strip_prefix, prepend_prefix, websocket, proxy_headers,
	root_dir, browse_enabled, custom_config, tls_mode, tls_cert_file, tls_key_file, tls_protocols, tls_on_demand, hsts_enabled,
	forward_auth_id, auth_bypass_paths, basic_auth_group_id, lan_only, ip_match_type, ip_match_not, ip_match_values,
	geoip_mode, geoip_countries, fail2ban_mode, fail2ban_file, crowdsec_mode, appsec_mode, threat_config, health_config,
	l4_protocol, l4_matcher, l4_sni, l4_alpn, l4_regex_pattern, l4_regex_count, l4_proxy_protocol,
	access_list_id, security_policy_id, ratelimit_config, reqlog_config, stats_api_config, maintenance_config,
	sort_order, created_at, updated_at, waf_config, endpoints_config, import_notes, status_page_config, redirect_to, redirect_code`

func scanHost(scan func(...interface{}) error) (models.Host, error) {
	var h models.Host
	var phJSON, threatJSON, healthJSON, rlJSON, logJSON, apiJSON, maintJSON, wafJSON, epJSON, spJSON string
	err := scan(
		&h.ID, &h.Name, &h.Hostnames, &h.Type, &h.Enabled, &h.Pending, &h.Color, &h.Notes, &h.SecurityTag,
		&h.Port80, &h.Port443, &h.CustomPorts, &h.ForceHTTPS,
		&h.DestScheme, &h.DestHost, &h.DestPort, &h.StripPrefix, &h.PrependPrefix, &h.WebSocket, &phJSON,
		&h.RootDir, &h.BrowseEnabled, &h.CustomConfig, &h.TLSMode, &h.TLSCertFile, &h.TLSKeyFile, &h.TLSProtocols, &h.TLSOnDemand, &h.HSTSEnabled,
		&h.ForwardAuthID, &h.AuthBypassPaths, &h.BasicAuthGroupID, &h.LANOnly, &h.IPMatchType, &h.IPMatchNot, &h.IPMatchValues,
		&h.GeoIPMode, &h.GeoIPCountries, &h.Fail2BanMode, &h.Fail2BanFile, &h.CrowdSecMode, &h.AppSecMode, &threatJSON, &healthJSON,
		&h.L4Protocol, &h.L4Matcher, &h.L4SNI, &h.L4ALPN, &h.L4RegexPattern, &h.L4RegexCount, &h.L4ProxyProtocol,
		&h.AccessListID, &h.SecurityPolicyID, &rlJSON, &logJSON, &apiJSON, &maintJSON,
		&h.SortOrder, &h.CreatedAt, &h.UpdatedAt, &wafJSON, &epJSON, &h.ImportNotes, &spJSON, &h.RedirectTo, &h.RedirectCode,
	)
	if err == nil && spJSON != "" {
		_ = json.Unmarshal([]byte(spJSON), &h.StatusPage)
	}
	if err == nil && epJSON != "" {
		var ep models.HostEndpoints
		if json.Unmarshal([]byte(epJSON), &ep) == nil {
			h.Listeners, h.Upstreams, h.LoadBalance = ep.Listeners, ep.Upstreams, ep.LoadBalance
		}
	}
	if err == nil && wafJSON != "" {
		_ = json.Unmarshal([]byte(wafJSON), &h.WAF)
	}
	if err == nil && maintJSON != "" {
		_ = json.Unmarshal([]byte(maintJSON), &h.Maintenance)
	}
	if err == nil && apiJSON != "" {
		_ = json.Unmarshal([]byte(apiJSON), &h.StatsAPI)
	}
	if err == nil && rlJSON != "" {
		_ = json.Unmarshal([]byte(rlJSON), &h.RateLimit)
	}
	if err == nil && logJSON != "" {
		_ = json.Unmarshal([]byte(logJSON), &h.RequestLog)
	}
	if err == nil && phJSON != "" {
		_ = json.Unmarshal([]byte(phJSON), &h.ProxyHeaders)
	}
	if err == nil && healthJSON != "" {
		_ = json.Unmarshal([]byte(healthJSON), &h.Health)
	}
	if err == nil && threatJSON != "" {
		_ = json.Unmarshal([]byte(threatJSON), &h.Threat)
	}
	return h, err
}

func endpointsJSON(h *models.Host) string {
	if len(h.Listeners) == 0 && len(h.Upstreams) == 0 && h.LoadBalance == (models.LoadBalance{}) {
		return ""
	}
	return marshalJSON(models.HostEndpoints{Listeners: h.Listeners, Upstreams: h.Upstreams, LoadBalance: h.LoadBalance})
}

func marshalProxyHeaders(ph models.ProxyHeaders) string {
	b, err := json.Marshal(ph)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// linkID stores a missing or non-positive link as NULL (foreign keys reject 0).
func linkID(p *int64) *int64 {
	if p == nil || *p <= 0 {
		return nil
	}
	return p
}

// linkError explains a host save that links to a deleted record.
func linkError(err error) error {
	if err != nil && strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		return fmt.Errorf("the linked forward auth provider, basic auth group or access list no longer exists: %w", err)
	}
	return err
}

func (db *DB) CreateHost(h *models.Host) (int64, error) {
	h.ForwardAuthID, h.BasicAuthGroupID, h.AccessListID = linkID(h.ForwardAuthID), linkID(h.BasicAuthGroupID), linkID(h.AccessListID)
	phJSON := marshalProxyHeaders(h.ProxyHeaders)
	res, err := db.conn.Exec(
		`INSERT INTO hosts (name, hostnames, type, enabled, pending, color, notes, security_tag,
			port_80, port_443, custom_ports, force_https,
			dest_scheme, dest_host, dest_port, strip_prefix, prepend_prefix, websocket, proxy_headers,
			root_dir, browse_enabled, custom_config, tls_mode, tls_cert_file, tls_key_file, tls_protocols, tls_on_demand, hsts_enabled,
			forward_auth_id, auth_bypass_paths, basic_auth_group_id, lan_only, ip_match_type, ip_match_not, ip_match_values,
			geoip_mode, geoip_countries, fail2ban_mode, fail2ban_file, crowdsec_mode, appsec_mode, threat_config, health_config,
			l4_protocol, l4_matcher, l4_sni, l4_alpn, l4_regex_pattern, l4_regex_count, l4_proxy_protocol,
			access_list_id, security_policy_id, ratelimit_config, reqlog_config, stats_api_config, maintenance_config,
			sort_order, waf_config, endpoints_config, import_notes, status_page_config, redirect_to, redirect_code)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.Name, h.Hostnames, h.Type, h.Enabled, true, h.Color, h.Notes, h.SecurityTag,
		h.Port80, h.Port443, h.CustomPorts, h.ForceHTTPS,
		h.DestScheme, h.DestHost, h.DestPort, h.StripPrefix, h.PrependPrefix, h.WebSocket, phJSON,
		h.RootDir, h.BrowseEnabled, h.CustomConfig, h.TLSMode, h.TLSCertFile, h.TLSKeyFile, h.TLSProtocols, h.TLSOnDemand, h.HSTSEnabled,
		h.ForwardAuthID, h.AuthBypassPaths, h.BasicAuthGroupID, h.LANOnly, h.IPMatchType, h.IPMatchNot, h.IPMatchValues,
		h.GeoIPMode, h.GeoIPCountries, h.Fail2BanMode, h.Fail2BanFile, h.CrowdSecMode, h.AppSecMode, marshalJSON(h.Threat), marshalJSON(h.Health),
		h.L4Protocol, h.L4Matcher, h.L4SNI, h.L4ALPN, h.L4RegexPattern, h.L4RegexCount, h.L4ProxyProtocol,
		h.AccessListID, h.SecurityPolicyID, marshalJSON(h.RateLimit), marshalJSON(h.RequestLog), marshalJSON(h.StatsAPI), marshalJSON(h.Maintenance),
		h.SortOrder, marshalJSON(h.WAF), endpointsJSON(h), h.ImportNotes, marshalJSON(h.StatusPage), h.RedirectTo, h.RedirectCode,
	)
	if err != nil {
		return 0, linkError(err)
	}
	_ = db.SetPendingReload(true)
	id, err := res.LastInsertId()
	if err == nil && h.ClientAuth != nil {
		err = db.SaveHostClientAuth(id, h.ClientAuth)
	}
	return id, err
}

func (db *DB) GetHost(id int64) (*models.Host, error) {
	row := db.conn.QueryRow(`SELECT `+hostSelectCols+` FROM hosts WHERE id = ?`, id)
	h, err := scanHost(row.Scan)
	if err != nil {
		return nil, err
	}
	f2b, cs, as := db.threatAllHosts()
	h.ResolveFail2Ban(f2b)
	h.ResolveCrowdSec(cs)
	h.ResolveAppSec(as)
	one := []models.Host{h}
	db.fillClientAuth(one)
	return &one[0], nil
}

func (db *DB) ListHosts() ([]models.Host, error) {
	rows, err := db.conn.Query(`SELECT ` + hostSelectCols + ` FROM hosts ORDER BY sort_order, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []models.Host
	for rows.Next() {
		h, err := scanHost(rows.Scan)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	f2b, cs, as := db.threatAllHosts()
	for i := range hosts {
		hosts[i].ResolveFail2Ban(f2b)
		hosts[i].ResolveCrowdSec(cs)
		hosts[i].ResolveAppSec(as)
	}
	db.fillClientAuth(hosts)
	return hosts, nil
}

// SetHostMaintenance stores a host's maintenance settings without marking it pending
// (switching maintenance on or off needs no reload once the page is in the Caddyfile).
func (db *DB) SetHostMaintenance(id int64, m models.HostMaintenance) error {
	_, err := db.conn.Exec(`UPDATE hosts SET maintenance_config=? WHERE id=?`, marshalJSON(m), id)
	return err
}

func (db *DB) UpdateHost(h *models.Host) error {
	h.ForwardAuthID, h.BasicAuthGroupID, h.AccessListID = linkID(h.ForwardAuthID), linkID(h.BasicAuthGroupID), linkID(h.AccessListID)
	phJSON := marshalProxyHeaders(h.ProxyHeaders)
	_, err := db.conn.Exec(
		`UPDATE hosts SET name=?, hostnames=?, type=?, enabled=?, pending=1, color=?, notes=?, security_tag=?,
			port_80=?, port_443=?, custom_ports=?, force_https=?,
			dest_scheme=?, dest_host=?, dest_port=?, strip_prefix=?, prepend_prefix=?, websocket=?, proxy_headers=?,
			root_dir=?, browse_enabled=?, custom_config=?, tls_mode=?, tls_cert_file=?, tls_key_file=?, tls_protocols=?, tls_on_demand=?, hsts_enabled=?,
			forward_auth_id=?, auth_bypass_paths=?, basic_auth_group_id=?, lan_only=?, ip_match_type=?, ip_match_not=?, ip_match_values=?,
			geoip_mode=?, geoip_countries=?, fail2ban_mode=?, fail2ban_file=?, crowdsec_mode=?, appsec_mode=?, threat_config=?, health_config=?,
			l4_protocol=?, l4_matcher=?, l4_sni=?, l4_alpn=?, l4_regex_pattern=?, l4_regex_count=?, l4_proxy_protocol=?,
			access_list_id=?, security_policy_id=?, ratelimit_config=?, reqlog_config=?, stats_api_config=?, maintenance_config=?,
			sort_order=?, waf_config=?, endpoints_config=?, import_notes=?, status_page_config=?, redirect_to=?, redirect_code=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?`,
		h.Name, h.Hostnames, h.Type, h.Enabled, h.Color, h.Notes, h.SecurityTag,
		h.Port80, h.Port443, h.CustomPorts, h.ForceHTTPS,
		h.DestScheme, h.DestHost, h.DestPort, h.StripPrefix, h.PrependPrefix, h.WebSocket, phJSON,
		h.RootDir, h.BrowseEnabled, h.CustomConfig, h.TLSMode, h.TLSCertFile, h.TLSKeyFile, h.TLSProtocols, h.TLSOnDemand, h.HSTSEnabled,
		h.ForwardAuthID, h.AuthBypassPaths, h.BasicAuthGroupID, h.LANOnly, h.IPMatchType, h.IPMatchNot, h.IPMatchValues,
		h.GeoIPMode, h.GeoIPCountries, h.Fail2BanMode, h.Fail2BanFile, h.CrowdSecMode, h.AppSecMode, marshalJSON(h.Threat), marshalJSON(h.Health),
		h.L4Protocol, h.L4Matcher, h.L4SNI, h.L4ALPN, h.L4RegexPattern, h.L4RegexCount, h.L4ProxyProtocol,
		h.AccessListID, h.SecurityPolicyID, marshalJSON(h.RateLimit), marshalJSON(h.RequestLog), marshalJSON(h.StatsAPI), marshalJSON(h.Maintenance),
		h.SortOrder, marshalJSON(h.WAF), endpointsJSON(h), h.ImportNotes, marshalJSON(h.StatusPage), h.RedirectTo, h.RedirectCode, h.ID,
	)
	if err == nil {
		_ = db.SetPendingReload(true)
	}
	if err == nil && h.ClientAuth != nil {
		return db.SaveHostClientAuth(h.ID, h.ClientAuth)
	}
	return linkError(err)
}

func (db *DB) DeleteHost(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM hosts WHERE id = ?`, id)
	if err == nil {
		_ = db.DeleteWAFExclusionsForHost(id)
		_ = db.SetPendingReload(true)
	}
	return err
}

// ReorderHosts stores a new host order. Only the hosts that moved are marked pending: the
// hosts that keep their order relative to each other (the longest such run) stay as they are.
func (db *DB) ReorderHosts(ids []int64) error {
	before := map[int64]int{}
	if hosts, err := db.ListHosts(); err == nil {
		for i, h := range hosts {
			before[h.ID] = i
		}
	}
	stay := unmovedIDs(ids, before)
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, id := range ids {
		q := `UPDATE hosts SET sort_order = ?, pending = 1 WHERE id = ?`
		if stay[id] {
			q = `UPDATE hosts SET sort_order = ? WHERE id = ?`
		}
		if _, err := tx.Exec(q, i, id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_ = db.SetPendingReload(true)
	return nil
}

func (db *DB) MarkHostPending(hostID int64) error {
	_, err := db.conn.Exec(`UPDATE hosts SET pending = 1 WHERE id = ?`, hostID)
	if err == nil {
		_ = db.SetPendingReload(true)
	}
	return err
}

func (db *DB) MarkAllHostsPending() error {
	_, err := db.conn.Exec(`UPDATE hosts SET pending = 1`)
	if err == nil {
		_ = db.SetPendingReload(true)
	}
	return err
}

func (db *DB) ClearAllPending() error {
	if _, err := db.conn.Exec(`UPDATE hosts SET pending = 0`); err != nil {
		return err
	}
	return db.SetPendingReload(false)
}

// ========== Routes ==========

const routeSelectCols = `id, host_id, path_matcher, type, dest_scheme, dest_host, dest_port,
	strip_prefix, prepend_prefix, websocket, proxy_headers, root_dir, browse_enabled, custom_config,
	forward_auth_id, auth_bypass_paths,
	l4_protocol, l4_matcher, l4_sni, l4_alpn, l4_regex_pattern, l4_regex_count, l4_proxy_protocol,
	disabled, sort_order, created_at, updated_at, access_override, access, notes, waf, endpoints_config, health_config, request_log, path_regex, threat_override, redirect_to, redirect_code`

func scanRoute(scan func(...interface{}) error) (models.Route, error) {
	var r models.Route
	var phJSON, accJSON, wafJSON, epJSON, hcJSON, rqJSON string
	err := scan(
		&r.ID, &r.HostID, &r.PathMatcher, &r.Type, &r.DestScheme, &r.DestHost, &r.DestPort,
		&r.StripPrefix, &r.PrependPrefix, &r.WebSocket, &phJSON, &r.RootDir, &r.BrowseEnabled, &r.CustomConfig,
		&r.ForwardAuthID, &r.AuthBypassPaths,
		&r.L4Protocol, &r.L4Matcher, &r.L4SNI, &r.L4ALPN, &r.L4RegexPattern, &r.L4RegexCount, &r.L4ProxyProtocol,
		&r.Disabled, &r.SortOrder, &r.CreatedAt, &r.UpdatedAt, &r.AccessOverride, &accJSON, &r.Notes, &wafJSON, &epJSON, &hcJSON, &rqJSON, &r.PathRegex, &r.ThreatOverride, &r.RedirectTo, &r.RedirectCode,
	)
	if err == nil && rqJSON != "" {
		_ = json.Unmarshal([]byte(rqJSON), &r.RequestLog)
	}
	if err == nil && epJSON != "" {
		var ep models.HostEndpoints
		if json.Unmarshal([]byte(epJSON), &ep) == nil {
			r.Upstreams, r.LoadBalance = ep.Upstreams, ep.LoadBalance
		}
	}
	if err == nil && hcJSON != "" {
		_ = json.Unmarshal([]byte(hcJSON), &r.Health)
	}
	if err == nil && wafJSON != "" {
		_ = json.Unmarshal([]byte(wafJSON), &r.WAF)
	}
	if err == nil && phJSON != "" {
		_ = json.Unmarshal([]byte(phJSON), &r.ProxyHeaders)
	}
	if err == nil && accJSON != "" {
		_ = json.Unmarshal([]byte(accJSON), &r.Access)
	}
	return r, err
}

// routeEndpointsJSON stores a route's upstreams and load balancing like a host's.
func routeEndpointsJSON(r *models.Route) string {
	return marshalJSON(models.HostEndpoints{Upstreams: r.Upstreams, LoadBalance: r.LoadBalance})
}

func marshalRouteAccess(a models.RouteAccess) string {
	b, err := json.Marshal(a)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// MigrateRouteForwardAuth moves the old route-level forward auth (applied on top of
// the host's rules) to a route access override with the host's rules plus that
// forward auth, so the generated config means the same.
func (db *DB) MigrateRouteForwardAuth() error {
	rows, err := db.conn.Query(`SELECT id FROM routes WHERE forward_auth_id IS NOT NULL AND forward_auth_id > 0 AND access_override = 0`)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		r, err := db.GetRoute(id)
		if err != nil {
			continue
		}
		h, err := db.GetHost(r.HostID)
		if err != nil {
			continue
		}
		a := models.AccessOf(h)
		a.ForwardAuthID, a.AuthBypassPaths = r.ForwardAuthID, r.AuthBypassPaths
		a.SecurityPolicyID, a.BasicAuthGroupID = nil, nil
		if _, err := db.conn.Exec(`UPDATE routes SET access_override = 1, access = ?, forward_auth_id = NULL, auth_bypass_paths = '' WHERE id = ?`,
			marshalRouteAccess(a), id); err != nil {
			return err
		}
	}
	return nil
}

// RoutesOverriding returns the enabled HTTP routes that have their own access control.
func (db *DB) RoutesOverriding(hostID int64) []models.Route {
	all, err := db.ListEnabledRoutesByHost(hostID)
	if err != nil {
		return nil
	}
	var out []models.Route
	for i := range all {
		if all[i].Overrides() {
			out = append(out, all[i])
		}
	}
	return out
}

// HostWithRouteAccess reports a host as using fail2ban or CrowdSec when one of its
// routes does, for the ban engine and the threat summary.
func (db *DB) HostWithRouteAccess(h models.Host) models.Host {
	for _, r := range db.RoutesOverriding(h.ID) {
		a := r.EffectiveAccess(&h)
		h.Fail2BanEnabled = h.Fail2BanEnabled || a.Fail2BanEnabled
		h.CrowdSecEnabled = h.CrowdSecEnabled || a.CrowdSecEnabled
	}
	return h
}

func (db *DB) CreateRoute(r *models.Route) (int64, error) {
	phJSON := marshalProxyHeaders(r.ProxyHeaders)
	res, err := db.conn.Exec(
		`INSERT INTO routes (host_id, path_matcher, type, dest_scheme, dest_host, dest_port,
			strip_prefix, prepend_prefix, websocket, proxy_headers, root_dir, browse_enabled, custom_config,
			forward_auth_id, auth_bypass_paths,
			l4_protocol, l4_matcher, l4_sni, l4_alpn, l4_regex_pattern, l4_regex_count, l4_proxy_protocol,
			disabled, sort_order, access_override, access, notes, waf, endpoints_config, health_config, request_log, path_regex, threat_override, redirect_to, redirect_code)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.HostID, r.PathMatcher, r.Type, r.DestScheme, r.DestHost, r.DestPort,
		r.StripPrefix, r.PrependPrefix, r.WebSocket, phJSON, r.RootDir, r.BrowseEnabled, r.CustomConfig,
		r.ForwardAuthID, r.AuthBypassPaths,
		r.L4Protocol, r.L4Matcher, r.L4SNI, r.L4ALPN, r.L4RegexPattern, r.L4RegexCount, r.L4ProxyProtocol,
		r.Disabled, r.SortOrder, r.AccessOverride, marshalRouteAccess(r.Access), r.Notes, marshalJSON(r.WAF),
		routeEndpointsJSON(r), marshalJSON(r.Health), marshalJSON(r.RequestLog), r.PathRegex, r.ThreatOverride, r.RedirectTo, r.RedirectCode,
	)
	if err != nil {
		return 0, err
	}
	_ = db.MarkHostPending(r.HostID)
	return res.LastInsertId()
}

func (db *DB) GetRoute(id int64) (*models.Route, error) {
	row := db.conn.QueryRow(`SELECT `+routeSelectCols+` FROM routes WHERE id = ?`, id)
	r, err := scanRoute(row.Scan)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (db *DB) ListRoutesByHost(hostID int64) ([]models.Route, error) {
	rows, err := db.conn.Query(`SELECT `+routeSelectCols+` FROM routes WHERE host_id = ? ORDER BY sort_order, id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var routes []models.Route
	for rows.Next() {
		r, err := scanRoute(rows.Scan)
		if err != nil {
			return nil, err
		}
		routes = append(routes, r)
	}
	return routes, rows.Err()
}

// ListEnabledRoutesByHost returns the routes that go into the Caddyfile.
func (db *DB) ListEnabledRoutesByHost(hostID int64) ([]models.Route, error) {
	all, err := db.ListRoutesByHost(hostID)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, r := range all {
		if !r.Disabled {
			out = append(out, r)
		}
	}
	return out, nil
}

func (db *DB) UpdateRoute(r *models.Route) error {
	phJSON := marshalProxyHeaders(r.ProxyHeaders)
	_, err := db.conn.Exec(
		`UPDATE routes SET path_matcher=?, type=?, dest_scheme=?, dest_host=?, dest_port=?,
			strip_prefix=?, prepend_prefix=?, websocket=?, proxy_headers=?, root_dir=?, browse_enabled=?, custom_config=?,
			forward_auth_id=?, auth_bypass_paths=?,
			l4_protocol=?, l4_matcher=?, l4_sni=?, l4_alpn=?, l4_regex_pattern=?, l4_regex_count=?, l4_proxy_protocol=?,
			disabled=?, sort_order=?, access_override=?, access=?, notes=?, waf=?, endpoints_config=?, health_config=?, request_log=?, path_regex=?, threat_override=?, redirect_to=?, redirect_code=?, updated_at=CURRENT_TIMESTAMP
		WHERE id=?`,
		r.PathMatcher, r.Type, r.DestScheme, r.DestHost, r.DestPort,
		r.StripPrefix, r.PrependPrefix, r.WebSocket, phJSON, r.RootDir, r.BrowseEnabled, r.CustomConfig,
		r.ForwardAuthID, r.AuthBypassPaths,
		r.L4Protocol, r.L4Matcher, r.L4SNI, r.L4ALPN, r.L4RegexPattern, r.L4RegexCount, r.L4ProxyProtocol,
		r.Disabled, r.SortOrder, r.AccessOverride, marshalRouteAccess(r.Access), r.Notes, marshalJSON(r.WAF),
		routeEndpointsJSON(r), marshalJSON(r.Health), marshalJSON(r.RequestLog), r.PathRegex, r.ThreatOverride, r.RedirectTo, r.RedirectCode, r.ID,
	)
	if err == nil {
		_ = db.MarkHostPending(r.HostID)
	}
	return err
}

// DeleteRouteCustomBlocks removes a route's own custom code.
func (db *DB) DeleteRouteCustomBlocks(routeID int64) error {
	_, err := db.conn.Exec(`DELETE FROM custom_blocks WHERE route_id = ?`, routeID)
	return err
}

func (db *DB) DeleteRoute(id int64) error {
	existing, _ := db.GetRoute(id)
	_, err := db.conn.Exec(`DELETE FROM routes WHERE id = ?`, id)
	if err == nil && existing != nil {
		_ = db.MarkHostPending(existing.HostID)
	}
	return err
}

func (db *DB) ReorderRoutes(hostID int64, ids []int64) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, id := range ids {
		if _, err := tx.Exec(`UPDATE routes SET sort_order = ? WHERE id = ? AND host_id = ?`, i, id, hostID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_ = db.MarkHostPending(hostID)
	return nil
}

// ========== Custom Blocks ==========

func (db *DB) CreateCustomBlock(cb *models.CustomBlock) (int64, error) {
	cb.RouteID = linkID(cb.RouteID)
	res, err := db.conn.Exec(
		`INSERT INTO custom_blocks (host_id, route_id, anchor_ref, line_index, content) VALUES (?, ?, ?, ?, ?)`,
		cb.HostID, cb.RouteID, cb.AnchorRef, cb.LineIndex, cb.Content,
	)
	if err != nil {
		return 0, err
	}
	_ = db.MarkHostPending(cb.HostID)
	return res.LastInsertId()
}

func (db *DB) GetCustomBlocksByHost(hostID int64) ([]models.CustomBlock, error) {
	rows, err := db.conn.Query(
		`SELECT id, host_id, route_id, anchor_ref, line_index, content, created_at, updated_at
		FROM custom_blocks WHERE host_id = ? ORDER BY line_index`, hostID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var blocks []models.CustomBlock
	for rows.Next() {
		var cb models.CustomBlock
		if err := rows.Scan(&cb.ID, &cb.HostID, &cb.RouteID, &cb.AnchorRef, &cb.LineIndex, &cb.Content, &cb.CreatedAt, &cb.UpdatedAt); err != nil {
			return nil, err
		}
		blocks = append(blocks, cb)
	}
	return blocks, rows.Err()
}

func (db *DB) GetCustomBlocksByRoute(routeID int64) ([]models.CustomBlock, error) {
	rows, err := db.conn.Query(
		`SELECT id, host_id, route_id, anchor_ref, line_index, content, created_at, updated_at
		FROM custom_blocks WHERE route_id = ? ORDER BY line_index`, routeID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var blocks []models.CustomBlock
	for rows.Next() {
		var cb models.CustomBlock
		if err := rows.Scan(&cb.ID, &cb.HostID, &cb.RouteID, &cb.AnchorRef, &cb.LineIndex, &cb.Content, &cb.CreatedAt, &cb.UpdatedAt); err != nil {
			return nil, err
		}
		blocks = append(blocks, cb)
	}
	return blocks, rows.Err()
}

func (db *DB) GetCustomBlock(id int64) (*models.CustomBlock, error) {
	cb := &models.CustomBlock{}
	err := db.conn.QueryRow(
		`SELECT id, host_id, route_id, anchor_ref, line_index, content, created_at, updated_at
		FROM custom_blocks WHERE id = ?`, id,
	).Scan(&cb.ID, &cb.HostID, &cb.RouteID, &cb.AnchorRef, &cb.LineIndex, &cb.Content, &cb.CreatedAt, &cb.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return cb, nil
}

func (db *DB) UpdateCustomBlock(cb *models.CustomBlock) error {
	_, err := db.conn.Exec(
		`UPDATE custom_blocks SET anchor_ref=?, line_index=?, content=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
		cb.AnchorRef, cb.LineIndex, cb.Content, cb.ID,
	)
	if err == nil {
		_ = db.MarkHostPending(cb.HostID)
	}
	return err
}

func (db *DB) DeleteCustomBlock(id int64) error {
	existing, _ := db.GetCustomBlock(id)
	_, err := db.conn.Exec(`DELETE FROM custom_blocks WHERE id = ?`, id)
	if err == nil && existing != nil {
		_ = db.MarkHostPending(existing.HostID)
	}
	return err
}

// ========== Forward Auth Providers ==========

func (db *DB) CreateForwardAuth(fa *models.ForwardAuthProvider) (int64, error) {
	res, err := db.conn.Exec(
		`INSERT INTO forward_auth_providers (name, url, auth_path, trust_headers, proxy_paths, health_check, preset, login_redirect, extra_config, health_path) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		fa.Name, fa.URL, fa.AuthPath, fa.TrustHeaders, fa.ProxyPaths, fa.HealthCheck, fa.Preset, fa.LoginRedirect, fa.ExtraConfig, fa.HealthPath,
	)
	if err != nil {
		return 0, err
	}
	_ = db.SetPendingReload(true)
	return res.LastInsertId()
}

func (db *DB) GetForwardAuth(id int64) (*models.ForwardAuthProvider, error) {
	fa := &models.ForwardAuthProvider{}
	err := db.conn.QueryRow(
		`SELECT id, name, url, auth_path, trust_headers, proxy_paths, health_check, preset, login_redirect, extra_config, health_path, created_at, updated_at
		FROM forward_auth_providers WHERE id = ?`, id,
	).Scan(&fa.ID, &fa.Name, &fa.URL, &fa.AuthPath, &fa.TrustHeaders, &fa.ProxyPaths, &fa.HealthCheck, &fa.Preset, &fa.LoginRedirect, &fa.ExtraConfig, &fa.HealthPath, &fa.CreatedAt, &fa.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return fa, nil
}

func (db *DB) ListForwardAuths() ([]models.ForwardAuthProvider, error) {
	rows, err := db.conn.Query(
		`SELECT id, name, url, auth_path, trust_headers, proxy_paths, health_check, preset, login_redirect, extra_config, health_path, created_at, updated_at FROM forward_auth_providers ORDER BY id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var providers []models.ForwardAuthProvider
	for rows.Next() {
		var fa models.ForwardAuthProvider
		if err := rows.Scan(&fa.ID, &fa.Name, &fa.URL, &fa.AuthPath, &fa.TrustHeaders, &fa.ProxyPaths, &fa.HealthCheck, &fa.Preset, &fa.LoginRedirect, &fa.ExtraConfig, &fa.HealthPath, &fa.CreatedAt, &fa.UpdatedAt); err != nil {
			return nil, err
		}
		providers = append(providers, fa)
	}
	return providers, rows.Err()
}

func (db *DB) UpdateForwardAuth(fa *models.ForwardAuthProvider) error {
	_, err := db.conn.Exec(
		`UPDATE forward_auth_providers SET name=?, url=?, auth_path=?, trust_headers=?, proxy_paths=?, health_check=?, preset=?, login_redirect=?, extra_config=?, health_path=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
		fa.Name, fa.URL, fa.AuthPath, fa.TrustHeaders, fa.ProxyPaths, fa.HealthCheck, fa.Preset, fa.LoginRedirect, fa.ExtraConfig, fa.HealthPath, fa.ID,
	)
	if err == nil {
		_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1 WHERE forward_auth_id = ?`, fa.ID)
		_ = db.SetPendingReload(true)
	}
	return err
}

func (db *DB) DeleteForwardAuth(id int64) error {
	_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1, forward_auth_id = NULL WHERE forward_auth_id = ?`, id)
	_, err := db.conn.Exec(`DELETE FROM forward_auth_providers WHERE id = ?`, id)
	if err == nil {
		_ = db.SetPendingReload(true)
	}
	return err
}

// ========== Basic Auth Groups ==========

func (db *DB) CreateBasicAuthGroup(g *models.BasicAuthGroup) (int64, error) {
	tx, err := db.conn.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	res, err := tx.Exec(
		`INSERT INTO basic_auth_groups (name, source_type, file_name) VALUES (?, ?, ?)`,
		g.Name, g.SourceType, g.FileName,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}

	for _, u := range g.Users {
		if u.Username == "" || u.PasswordHash == "" {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO basic_auth_users (group_id, username, password_hash) VALUES (?, ?, ?)`,
			id, u.Username, u.PasswordHash,
		); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	_ = db.SetPendingReload(true)
	return id, nil
}

func (db *DB) GetBasicAuthGroup(id int64) (*models.BasicAuthGroup, error) {
	g := &models.BasicAuthGroup{}
	err := db.conn.QueryRow(
		`SELECT id, name, source_type, file_name, created_at, updated_at FROM basic_auth_groups WHERE id = ?`, id,
	).Scan(&g.ID, &g.Name, &g.SourceType, &g.FileName, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, err
	}
	users, err := db.getBasicAuthUsers(g.ID)
	if err != nil {
		return nil, err
	}
	g.Users = users
	return g, nil
}

func (db *DB) ListBasicAuthGroups() ([]models.BasicAuthGroup, error) {
	rows, err := db.conn.Query(`SELECT id, name, source_type, file_name, created_at, updated_at FROM basic_auth_groups ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var groups []models.BasicAuthGroup
	for rows.Next() {
		var g models.BasicAuthGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.SourceType, &g.FileName, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range groups {
		users, err := db.getBasicAuthUsers(groups[i].ID)
		if err != nil {
			return nil, err
		}
		groups[i].Users = users
	}
	return groups, nil
}

func (db *DB) getBasicAuthUsers(groupID int64) ([]models.BasicAuthUser, error) {
	rows, err := db.conn.Query(`SELECT username, password_hash FROM basic_auth_users WHERE group_id = ? ORDER BY id`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []models.BasicAuthUser
	for rows.Next() {
		var u models.BasicAuthUser
		if err := rows.Scan(&u.Username, &u.PasswordHash); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (db *DB) UpdateBasicAuthGroup(g *models.BasicAuthGroup) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(
		`UPDATE basic_auth_groups SET name=?, source_type=?, file_name=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
		g.Name, g.SourceType, g.FileName, g.ID,
	); err != nil {
		return err
	}

	if _, err := tx.Exec(`DELETE FROM basic_auth_users WHERE group_id = ?`, g.ID); err != nil {
		return err
	}
	for _, u := range g.Users {
		if u.Username == "" || u.PasswordHash == "" {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO basic_auth_users (group_id, username, password_hash) VALUES (?, ?, ?)`,
			g.ID, u.Username, u.PasswordHash,
		); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1 WHERE basic_auth_group_id = ?`, g.ID)
	_ = db.SetPendingReload(true)
	return nil
}

func (db *DB) DeleteBasicAuthGroup(id int64) error {
	_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1, basic_auth_group_id = NULL WHERE basic_auth_group_id = ?`, id)
	_, err := db.conn.Exec(`DELETE FROM basic_auth_groups WHERE id = ?`, id)
	if err == nil {
		_ = db.SetPendingReload(true)
	}
	return err
}

// ========== TLS Config ==========

func (db *DB) GetTLSConfig() (*models.TLSConfig, error) {
	tc := &models.TLSConfig{}
	err := db.conn.QueryRow(
		`SELECT id, acme_email, cert_authority, dns_provider, dns_credentials, acme_profile, renewal_window_ratio, dns_provider_id,
			tls_protocols, on_demand, on_demand_interval, on_demand_burst FROM tls_config WHERE id = 1`,
	).Scan(&tc.ID, &tc.AcmeEmail, &tc.CertAuthority, &tc.DNSProvider, &tc.DNSCredentials, &tc.ACMEProfile, &tc.RenewalWindowRatio, &tc.DNSProviderID,
		&tc.TLSProtocols, &tc.OnDemand, &tc.OnDemandInterval, &tc.OnDemandBurst)
	if err != nil {
		return nil, err
	}
	if tc.DNSCredentials, err = db.open(tc.DNSCredentials); err != nil {
		return nil, err
	}
	if tc.Resolvers, err = db.tlsResolvers(); err != nil {
		return nil, err
	}
	return tc, nil
}

func (db *DB) SaveTLSConfig(tc *models.TLSConfig) error {
	creds, err := db.seal(tc.DNSCredentials)
	if err != nil {
		return err
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = pinWildcardsToDefault(context.Background(), tx); err != nil {
		return err
	}
	if _, err = tx.Exec(
		`UPDATE tls_config SET acme_email=?, cert_authority=?, dns_provider=?, dns_credentials=?, acme_profile=?, renewal_window_ratio=?, dns_provider_id=?,
			tls_protocols=?, on_demand=?, on_demand_interval=?, on_demand_burst=? WHERE id=1`,
		tc.AcmeEmail, tc.CertAuthority, tc.DNSProvider, creds, tc.ACMEProfile, tc.RenewalWindowRatio, tc.DNSProviderID,
		tc.TLSProtocols, tc.OnDemand, tc.OnDemandInterval, tc.OnDemandBurst,
	); err != nil {
		return err
	}
	if err = saveTLSResolvers(tx, tc.Resolvers); err != nil {
		return err
	}
	if err = tx.Commit(); err == nil {
		_ = db.SetPendingReload(true)
	}
	return err
}

// ========== Global Settings ==========

func (db *DB) GetGlobalSettings() (*models.GlobalSettings, error) {
	gs := &models.GlobalSettings{}
	var threatJSON string
	err := db.conn.QueryRow(
		`SELECT id, global_force_https, unknown_host_action, unknown_host_redirect_url, unknown_host_html, geoip_db_path, geoip_mode, geoip_countries,
			fail2ban_file, fail2ban_all_hosts, crowdsec_all_hosts, crowdsec_api_url, crowdsec_api_key, crowdsec_ticker_interval, appsec_all_hosts, appsec_url, appsec_fail_open, storage_dir, threat_settings,
			auto_start_caddy, auto_restart_caddy, restart_max_attempts, restart_delay_seconds, caddy_binary, pending_reload, http_port, https_port, trusted_proxies, caddy_app_log, caddy_access_log, cmddy_log, caddy_mem_limit FROM global_settings WHERE id = 1`,
	).Scan(&gs.ID, &gs.GlobalForceHTTPS, &gs.UnknownHostAction, &gs.UnknownHostRedirectURL, &gs.UnknownHostHTML, &gs.GeoIPDBPath, &gs.GeoIPMode, &gs.GeoIPCountries,
		&gs.Fail2BanFile, &gs.Fail2BanAllHosts, &gs.CrowdSecAllHosts, &gs.CrowdSecAPIURL, &gs.CrowdSecAPIKey, &gs.CrowdSecTickerInterval, &gs.AppSecAllHosts, &gs.AppSecURL, &gs.AppSecFailOpen, &gs.StorageDir, &threatJSON,
		&gs.AutoStartCaddy, &gs.AutoRestartCaddy, &gs.RestartMaxAttempts, &gs.RestartDelaySeconds, &gs.CaddyBinary, &gs.PendingReload, &gs.HTTPPort, &gs.HTTPSPort, &gs.TrustedProxies, &gs.CaddyAppLog, &gs.CaddyAccessLog, &gs.CMDdyLog, &gs.CaddyMemLimit)
	if err != nil {
		return nil, err
	}
	gs.Threat = models.DefaultThreatSettings()
	if strings.TrimSpace(threatJSON) != "" {
		_ = json.Unmarshal([]byte(threatJSON), &gs.Threat)
	}
	return gs, nil
}

// SaveThreatSettings stores the fail2ban / CrowdSec management options. Whitelist
// changes affect the Caddyfile, so hosts using fail2ban or CrowdSec become pending.
func (db *DB) SaveThreatSettings(ts models.ThreatSettings, markPending bool) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET threat_settings = ? WHERE id = 1`, marshalJSON(ts))
	if err == nil && markPending {
		_ = db.SetPendingReload(true)
		_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1 WHERE ` + fail2banHostsWhere + ` OR ` + crowdsecHostsWhere + ` OR ` + appsecHostsWhere)
	}
	return err
}

// fail2banHostsWhere selects the HTTP hosts that use fail2ban (on, or inheriting a global "on").
const fail2banHostsWhere = `(type != 'l4' AND (fail2ban_mode = 'on' OR (fail2ban_mode = '' AND
	(SELECT fail2ban_all_hosts FROM global_settings WHERE id = 1) = 1)))`

// crowdsecHostsWhere selects the hosts that use the CrowdSec bouncer (on, or inheriting a global "on").
const crowdsecHostsWhere = `(crowdsec_mode = 'on' OR (crowdsec_mode = '' AND
	(SELECT crowdsec_all_hosts FROM global_settings WHERE id = 1) = 1))`

// appsecHostsWhere selects the HTTP hosts that use CrowdSec AppSec.
const appsecHostsWhere = `(type != 'l4' AND (appsec_mode = 'on' OR (appsec_mode = '' AND
	(SELECT appsec_all_hosts FROM global_settings WHERE id = 1) = 1)))`

// threatAllHosts returns the global "every host" settings of fail2ban, CrowdSec and AppSec.
func (db *DB) threatAllHosts() (f2b, cs, as bool) {
	_ = db.conn.QueryRow(`SELECT fail2ban_all_hosts, crowdsec_all_hosts, appsec_all_hosts FROM global_settings WHERE id = 1`).Scan(&f2b, &cs, &as)
	return
}

// Fail2BanAllHosts reports the global setting that turns fail2ban on for every host
// that inherits it.
func (db *DB) Fail2BanAllHosts() bool {
	var on bool
	_ = db.conn.QueryRow(`SELECT fail2ban_all_hosts FROM global_settings WHERE id = 1`).Scan(&on)
	return on
}

// MarkFail2BanHostsPending flags the hosts using fail2ban as having unapplied changes.
func (db *DB) MarkFail2BanHostsPending() {
	_ = db.SetPendingReload(true)
	_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1 WHERE ` + fail2banHostsWhere)
}

func marshalJSON(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func (db *DB) SaveGlobalSettings(gs *models.GlobalSettings) error {
	_, err := db.conn.Exec(
		`UPDATE global_settings SET global_force_https=?, unknown_host_action=?, unknown_host_redirect_url=?, unknown_host_html=?, geoip_db_path=?, geoip_mode=?, geoip_countries=?,
			fail2ban_file=?, fail2ban_all_hosts=?, crowdsec_all_hosts=?, crowdsec_api_url=?, crowdsec_api_key=?, crowdsec_ticker_interval=?, appsec_all_hosts=?, appsec_url=?, appsec_fail_open=?, storage_dir=?, http_port=?, https_port=?, trusted_proxies=?, pending_reload=1 WHERE id=1`,
		gs.GlobalForceHTTPS, gs.UnknownHostAction, gs.UnknownHostRedirectURL, gs.UnknownHostHTML, gs.GeoIPDBPath, gs.GeoIPMode, gs.GeoIPCountries,
		gs.Fail2BanFile, gs.Fail2BanAllHosts, gs.CrowdSecAllHosts, gs.CrowdSecAPIURL, gs.CrowdSecAPIKey, gs.CrowdSecTickerInterval, gs.AppSecAllHosts, gs.AppSecURL, gs.AppSecFailOpen, gs.StorageDir, gs.HTTPPort, gs.HTTPSPort, gs.TrustedProxies,
	)
	if err == nil {
		// Global settings affect every generated host block.
		_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1`)
	}
	return err
}

// SaveSupervisorSettings stores the Caddy process supervision options. They do not change
// the generated Caddyfile, so nothing is marked pending.
func (db *DB) SaveSupervisorSettings(gs *models.GlobalSettings) error {
	_, err := db.conn.Exec(
		`UPDATE global_settings SET auto_start_caddy=?, auto_restart_caddy=?, restart_max_attempts=?, restart_delay_seconds=?, caddy_app_log=?, caddy_access_log=?, cmddy_log=?, caddy_mem_limit=? WHERE id=1`,
		gs.AutoStartCaddy, gs.AutoRestartCaddy, gs.RestartMaxAttempts, gs.RestartDelaySeconds, gs.CaddyAppLog, gs.CaddyAccessLog, gs.CMDdyLog, gs.CaddyMemLimit,
	)
	return err
}

// SetCaddyBinary stores which custom build to run ("" = config.yaml caddy_bin).
func (db *DB) SetCaddyBinary(name string) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET caddy_binary = ? WHERE id = 1`, name)
	return err
}

func (db *DB) SetPendingReload(pending bool) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET pending_reload = ? WHERE id = 1`, pending)
	return err
}

// ========== Caddy Plugins ==========

func (db *DB) CreatePlugin(p *models.CaddyPlugin) (int64, error) {
	res, err := db.conn.Exec(
		`INSERT INTO caddy_plugins (module_path, version, enabled) VALUES (?, ?, ?)`,
		p.ModulePath, p.Version, p.Enabled,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (db *DB) ListPlugins() ([]models.CaddyPlugin, error) {
	rows, err := db.conn.Query(
		`SELECT id, module_path, version, enabled, created_at FROM caddy_plugins ORDER BY id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var plugins []models.CaddyPlugin
	for rows.Next() {
		var p models.CaddyPlugin
		if err := rows.Scan(&p.ID, &p.ModulePath, &p.Version, &p.Enabled, &p.CreatedAt); err != nil {
			return nil, err
		}
		plugins = append(plugins, p)
	}
	return plugins, rows.Err()
}

func (db *DB) UpdatePlugin(p *models.CaddyPlugin) error {
	_, err := db.conn.Exec(
		`UPDATE caddy_plugins SET module_path=?, version=?, enabled=? WHERE id=?`,
		p.ModulePath, p.Version, p.Enabled, p.ID,
	)
	return err
}

func (db *DB) DeletePlugin(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM caddy_plugins WHERE id = ?`, id)
	return err
}

// ========== Audit Logs ==========

func (db *DB) CreateAuditLog(log *models.AuditLog) error {
	_, err := db.conn.Exec(
		`INSERT INTO audit_logs (user_id, username, action, details) VALUES (?, ?, ?, ?)`,
		log.UserID, log.Username, log.Action, log.Details,
	)
	return err
}

func (db *DB) ListAuditLogs(offset, limit int) ([]models.AuditLog, int, error) {
	var total int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM audit_logs`).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := db.conn.Query(
		`SELECT id, user_id, username, action, details, created_at FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?`,
		limit, offset,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var logs []models.AuditLog
	for rows.Next() {
		var l models.AuditLog
		if err := rows.Scan(&l.ID, &l.UserID, &l.Username, &l.Action, &l.Details, &l.CreatedAt); err != nil {
			return nil, 0, err
		}
		logs = append(logs, l)
	}
	return logs, total, rows.Err()
}

// ========== Wildcard certificates ==========

func (db *DB) ListWildcardCerts() ([]models.WildcardCert, error) {
	rows, err := db.conn.Query(`SELECT id, domain, enabled, notes, created_at, dns_provider_id FROM wildcard_certs ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.WildcardCert
	for rows.Next() {
		var w models.WildcardCert
		if err := rows.Scan(&w.ID, &w.Domain, &w.Enabled, &w.Notes, &w.CreatedAt, &w.DNSProviderID); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (db *DB) CreateWildcardCert(w *models.WildcardCert) (int64, error) {
	if w.DNSProviderID == 0 {
		var err error
		if w.DNSProviderID, err = db.wildcardProvider(); err != nil {
			return 0, err
		}
	}
	res, err := db.conn.Exec(`INSERT INTO wildcard_certs (domain, enabled, notes, dns_provider_id) VALUES (?, ?, ?, ?)`, w.Domain, w.Enabled, w.Notes, w.DNSProviderID)
	if err != nil {
		return 0, err
	}
	db.markWildcardChange()
	return res.LastInsertId()
}

func (db *DB) UpdateWildcardCert(w *models.WildcardCert) error {
	var err error
	if w.DNSProviderID == 0 {
		if w.DNSProviderID, err = db.wildcardProvider(); err != nil {
			return err
		}
	}
	_, err = db.conn.Exec(`UPDATE wildcard_certs SET enabled = ?, notes = ?, dns_provider_id = ? WHERE id = ?`, w.Enabled, w.Notes, w.DNSProviderID, w.ID)
	if err == nil {
		db.markWildcardChange()
	}
	return err
}

func (db *DB) DeleteWildcardCert(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM wildcard_certs WHERE id = ?`, id)
	if err == nil {
		db.markWildcardChange()
	}
	return err
}

// markWildcardChange flags a pending apply; wildcard certificates can change every host's certificate.
func (db *DB) markWildcardChange() {
	_ = db.SetPendingReload(true)
	_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1`)
}

// ========== Bans (built-in fail2ban engine) ==========

const banCols = `b.id, b.ip, b.host_id, COALESCE(h.name, ''), b.reason, b.source, b.failures, b.created_at, b.expires_at, b.unbanned_at, b.unbanned_by`

func scanBan(scan func(...interface{}) error) (models.Ban, error) {
	var b models.Ban
	var exp, unb sql.NullTime
	err := scan(&b.ID, &b.IP, &b.HostID, &b.HostName, &b.Reason, &b.Source, &b.Failures, &b.CreatedAt, &exp, &unb, &b.UnbannedBy)
	if exp.Valid {
		t := exp.Time
		b.ExpiresAt = &t
	}
	if unb.Valid {
		t := unb.Time
		b.UnbannedAt = &t
	}
	return b, err
}

func (db *DB) queryBans(where string, args ...interface{}) ([]models.Ban, error) {
	rows, err := db.conn.Query(`SELECT `+banCols+` FROM bans b LEFT JOIN hosts h ON h.id = b.host_id `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Ban{}
	for rows.Next() {
		b, err := scanBan(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ActiveBans returns bans in force now.
func (db *DB) ActiveBans() ([]models.Ban, error) {
	return db.queryBans(`WHERE b.unbanned_at IS NULL AND (b.expires_at IS NULL OR b.expires_at > ?) ORDER BY b.created_at DESC`, time.Now().UTC())
}

// ActiveBanRanges returns the CIDR ranges banned on hostID and, with global, on every
// host, sorted.
func (db *DB) ActiveBanRanges(hostID int64, global bool) []string {
	other := hostID
	if global {
		other = 0
	}
	rows, err := db.conn.Query(`SELECT DISTINCT ip FROM bans WHERE ip LIKE '%/%' AND unbanned_at IS NULL
		AND (expires_at IS NULL OR expires_at > ?) AND host_id IN (?, ?) ORDER BY ip`, time.Now().UTC(), other, hostID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil {
			out = append(out, ip)
		}
	}
	return out
}

// RecentBans returns the newest bans (active or not).
func (db *DB) RecentBans(limit int) ([]models.Ban, error) {
	return db.queryBans(`ORDER BY b.created_at DESC LIMIT ?`, limit)
}

// BansSince returns bans created after t.
func (db *DB) BansSince(t time.Time) ([]models.Ban, error) {
	return db.queryBans(`WHERE b.created_at >= ? ORDER BY b.created_at DESC`, t.UTC())
}

// PreviousBanCount counts earlier bans of ip (for increasing ban times).
func (db *DB) PreviousBanCount(ip string, since time.Time) int {
	var n int
	_ = db.conn.QueryRow(`SELECT COUNT(*) FROM bans WHERE ip = ? AND created_at >= ?`, ip, since.UTC()).Scan(&n)
	return n
}

func (db *DB) CreateBan(b *models.Ban) (int64, error) {
	var exp interface{}
	if b.ExpiresAt != nil {
		exp = b.ExpiresAt.UTC()
	}
	res, err := db.conn.Exec(`INSERT INTO bans (ip, host_id, reason, source, failures, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		b.IP, b.HostID, b.Reason, b.Source, b.Failures, b.CreatedAt.UTC(), exp)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetBanExpiry changes when an active ban ends (nil = never).
func (db *DB) SetBanExpiry(id int64, exp *time.Time) error {
	var v interface{}
	if exp != nil {
		v = exp.UTC()
	}
	_, err := db.conn.Exec(`UPDATE bans SET expires_at = ? WHERE id = ? AND unbanned_at IS NULL`, v, id)
	return err
}

// Unban lifts every active ban of ip (hostID < 0 = any host) and returns how many were lifted.
func (db *DB) Unban(ip string, hostID int64, by string) (int64, error) {
	q := `UPDATE bans SET unbanned_at = ?, unbanned_by = ? WHERE ip = ? AND unbanned_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`
	args := []interface{}{time.Now().UTC(), by, ip, time.Now().UTC()}
	if hostID >= 0 {
		q += ` AND host_id = ?`
		args = append(args, hostID)
	}
	res, err := db.conn.Exec(q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// UnbanID lifts one ban.
func (db *DB) UnbanID(id int64, by string) error {
	_, err := db.conn.Exec(`UPDATE bans SET unbanned_at = ?, unbanned_by = ? WHERE id = ? AND unbanned_at IS NULL`, time.Now().UTC(), by, id)
	return err
}

// PruneBans deletes ban history older than t.
func (db *DB) PruneBans(t time.Time) {
	_, _ = db.conn.Exec(`DELETE FROM bans WHERE created_at < ? AND (unbanned_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at < ?))`, t.UTC(), time.Now().UTC())
}

// SetUserRole changes only a user's role.
func (db *DB) SetUserRole(id int64, role string) error {
	_, err := db.conn.Exec(`UPDATE users SET role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, role, id)
	return err
}

// HasUsersOrHosts reports whether any database user or host exists. It decides whether
// an installation from before config.yaml's installed flag was already set up.
func (db *DB) HasUsersOrHosts() (bool, error) {
	var n int
	err := db.conn.QueryRow(`SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM hosts)`).Scan(&n)
	return n > 0, err
}
