package database

// Schema versioning. The schema version is stored in SQLite's PRAGMA user_version.
//
// migrate() (database.go) is the idempotent baseline: it creates missing tables and
// columns on every start. Changes that are not simply "add a table or column" (indexes,
// triggers, table rebuilds, data fixes) are numbered migrations below. Each runs once,
// in its own transaction that also stores its version, so an interrupted upgrade
// resumes where it stopped. Before an existing database is upgraded it is copied to
// <db>.pre-v<N>-<time>.bak (the newest 5 copies are kept).
//
// To change the schema: append a migration with the next version and raise
// SchemaVersion. Never edit or renumber a released migration.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// SchemaVersion is the schema version this build creates and upgrades to.
const SchemaVersion = 30

// BackupsKept is how many pre-migration backups are kept next to the database.
const BackupsKept = 5

// AuditRetention is how long audit log entries are kept.
const AuditRetention = 365 * 24 * time.Hour

type execer interface {
	ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error)
}

type migration struct {
	version int
	name    string
	up      func(ctx context.Context, tx *sql.Tx) error
	// noFK runs the migration with foreign key enforcement off (table rebuilds);
	// PRAGMA foreign_key_check must pass before it commits.
	noFK bool
}

var migrations = []migration{
	{1, "baseline", func(context.Context, *sql.Tx) error { return nil }, false},
	{2, "indexes", migrateIndexes, false},
	{3, "user rename and delete cascades", migrateUserTriggers, false},
	{4, "foreign keys for host links and custom blocks", migrateForeignKeys, true},
	{5, "health check types per host kind", migrateHealthModes, false},
	{6, "auth bypass paths become inherit routes", migrateBypassPaths, false},
	{7, "error pages", migrateErrorPages, false},
	{8, "notification channels and history tables", migrateNotifyChannels, false},
	{9, "error pages for 5xx errors", migrateErrorPages5xx, false},
	{10, "global TLS versions and on-demand TLS", migrateTLSOnDemand, false},
	{11, "custom error pages stored on disk", migrateErrorPagesOnDisk, false},
	{12, "local DNS sync", migrateLocalDNS, false},
	{13, "dynamic DNS", migrateDDNS, false},
	{14, "local DNS settings per server", migrateLocalDNSPerServer, false},
	{15, "DNS resolvers for TLS", migrateTLSResolvers, false},
	{16, "dashboards per user", migrateDashboards, false},
	{17, "Caddy memory limit", migrateCaddyMemLimit, false},
	{18, "system condition alerts", migrateSystemAlerts, false},
	{19, "client certificates", migrateClientCerts, false},
	{20, "fail2ban inherited from a global setting", migrateFail2BanMode, false},
	{21, "CrowdSec inherited from a global setting", migrateCrowdSecMode, false},
	{22, "route threat blocking chosen apart from access control", migrateRouteThreatOverride, false},
	{23, "redirect hosts and routes", migrateRedirects, false},
	{24, "port tunnel WireGuard interface, agents and forwards", migratePortTunnel, false},
	{25, "agents shared by several CMDdy instances", migrateSharedAgents, false},
	{26, "agent connection type", migrateAgentTransport, false},
	{27, "local DNS wildcards", migrateLocalDNSWildcards, false},
	{28, "wildcards keep their DNS-01 provider", pinWildcardsToDefault, false},
	{29, "log files per stream", migrateLogFormats, false},
	{30, "CrowdSec AppSec", migrateAppSec, false},
}

// schemaState reports whether the database already had tables and its stored version.
func (db *DB) schemaState() (existed bool, version int, err error) {
	var n int
	if err = db.conn.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).Scan(&n); err != nil {
		return
	}
	err = db.conn.QueryRow(`PRAGMA user_version`).Scan(&version)
	return n > 0, version, err
}

// SchemaVersion returns the version stored in the database.
func (db *DB) SchemaVersion() int {
	var v int
	_ = db.conn.QueryRow(`PRAGMA user_version`).Scan(&v)
	return v
}

// backupBeforeMigrate copies the database before an upgrade and prunes old copies.
func (db *DB) backupBeforeMigrate(target int) (string, error) {
	if db.path == "" || strings.HasPrefix(db.path, ":memory:") || strings.HasPrefix(db.path, "file:") {
		return "", nil
	}
	path := fmt.Sprintf("%s.pre-v%d-%s.bak", db.path, target, time.Now().UTC().Format("20060102-150405"))
	if err := db.BackupTo(path); err != nil {
		return "", err
	}
	_ = os.Chmod(path, 0o600)
	pruneBackups(db.path, BackupsKept)
	return path, nil
}

// SchemaBackups lists the pre-migration backups of a database, newest first.
func SchemaBackups(dbPath string) []string {
	files, _ := filepath.Glob(dbPath + ".pre-v*.bak")
	type f struct {
		p string
		t time.Time
	}
	var list []f
	for _, p := range files {
		if st, err := os.Stat(p); err == nil {
			list = append(list, f{p, st.ModTime()})
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if !list[i].t.Equal(list[j].t) {
			return list[i].t.After(list[j].t)
		}
		return list[i].p > list[j].p
	})
	out := make([]string, len(list))
	for i := range list {
		out[i] = list[i].p
	}
	return out
}

func pruneBackups(dbPath string, keep int) {
	for i, p := range SchemaBackups(dbPath) {
		if i >= keep {
			_ = os.Remove(p)
		}
	}
}

// upgradeSchema runs the numbered migrations newer than from.
func (db *DB) upgradeSchema(from int, quiet bool) error {
	if from > SchemaVersion {
		log.Printf("database schema v%d is newer than this version of CMDdy knows (v%d); a newer CMDdy was used with this database", from, SchemaVersion)
		return nil
	}
	// Migrations that read sealed settings find the database (and its key) in ctx.
	ctx := context.WithValue(context.Background(), dbCtxKey{}, db)
	c, err := db.conn.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	for _, m := range migrations {
		if m.version <= from {
			continue
		}
		if err := runMigration(ctx, c, m); err != nil {
			return fmt.Errorf("schema v%d (%s): %w", m.version, m.name, err)
		}
		if !quiet {
			log.Printf("database schema upgraded to v%d (%s)", m.version, m.name)
		}
	}
	return nil
}

func runMigration(ctx context.Context, c *sql.Conn, m migration) (err error) {
	if m.noFK {
		if _, err = c.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
			return err
		}
		defer func() {
			if _, e := c.ExecContext(ctx, `PRAGMA foreign_keys = ON`); e != nil && err == nil {
				err = e
			}
		}()
	}
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = m.up(ctx, tx); err != nil {
		return err
	}
	if m.noFK {
		if err = foreignKeyCheck(ctx, tx); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, m.version)); err != nil {
		return err
	}
	return tx.Commit()
}

// foreignKeyCheck fails when any row references a missing parent row.
func foreignKeyCheck(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var bad []string
	for rows.Next() {
		var table, parent string
		var rowid sql.NullInt64
		var fkid int
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return err
		}
		bad = append(bad, fmt.Sprintf("%s row %d -> %s", table, rowid.Int64, parent))
	}
	if len(bad) > 0 {
		return fmt.Errorf("foreign key check failed: %s", strings.Join(bad, ", "))
	}
	return rows.Err()
}

// v2: indexes for the lookups the app does on every page and config build.
func migrateIndexes(ctx context.Context, tx *sql.Tx) error {
	return execAll(ctx, tx,
		`CREATE INDEX IF NOT EXISTS idx_routes_host ON routes(host_id, sort_order)`,
		`CREATE INDEX IF NOT EXISTS idx_custom_blocks_host ON custom_blocks(host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_custom_blocks_route ON custom_blocks(route_id)`,
		`CREATE INDEX IF NOT EXISTS idx_basic_auth_users_group ON basic_auth_users(group_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_permissions_user ON user_permissions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(username)`,
		`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(username)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at)`,
	)
}

// v3: a user's two-factor secret, passkeys, API tokens and sign-ins follow a rename and
// go with the user on delete. They are keyed by username (the config.yaml admin has no
// users row), so triggers keep them linked instead of foreign keys. Without this a
// renamed user lost them, and a new user created with the old name inherited them.
func migrateUserTriggers(ctx context.Context, tx *sql.Tx) error {
	return execAll(ctx, tx,
		`DROP TRIGGER IF EXISTS trg_users_rename`,
		`CREATE TRIGGER trg_users_rename AFTER UPDATE OF username ON users
		WHEN OLD.username <> NEW.username BEGIN
			DELETE FROM user_totp WHERE username = lower(NEW.username) AND lower(OLD.username) <> lower(NEW.username);
			UPDATE user_totp SET username = lower(NEW.username) WHERE username = lower(OLD.username);
			DELETE FROM passkey_users WHERE username = NEW.username;
			UPDATE passkey_users SET username = NEW.username WHERE username = OLD.username;
			UPDATE passkeys SET username = NEW.username WHERE username = OLD.username;
			UPDATE api_tokens SET username = NEW.username WHERE username = OLD.username;
			UPDATE sessions SET username = NEW.username WHERE user_id = NEW.id;
		END`,
		`DROP TRIGGER IF EXISTS trg_users_delete`,
		`CREATE TRIGGER trg_users_delete AFTER DELETE ON users BEGIN
			DELETE FROM sessions WHERE user_id = OLD.id;
			DELETE FROM user_totp WHERE username = lower(OLD.username);
			DELETE FROM passkeys WHERE username = OLD.username;
			DELETE FROM passkey_users WHERE username = OLD.username;
			DELETE FROM api_tokens WHERE username = OLD.username;
		END`,
		// Sign-ins of users deleted before this version (user 0 is the config.yaml admin).
		`DELETE FROM sessions WHERE user_id <> 0 AND user_id NOT IN (SELECT id FROM users)`,
	)
}

// hostLinks are the host columns that point at shared records. Deleting the record
// unlinks it from hosts (the Delete functions also mark those hosts pending).
var hostLinks = [][2]string{
	{"forward_auth_id", "forward_auth_providers"},
	{"basic_auth_group_id", "basic_auth_groups"},
	{"access_list_id", "access_lists"},
}

// cleanOrphans removes or unlinks rows that point at records that no longer exist.
func cleanOrphans(ctx context.Context, x execer) error {
	stmts := []string{
		`DELETE FROM routes WHERE host_id NOT IN (SELECT id FROM hosts)`,
		`DELETE FROM custom_blocks WHERE host_id NOT IN (SELECT id FROM hosts)`,
		`UPDATE custom_blocks SET route_id = NULL WHERE route_id IS NOT NULL AND route_id <= 0`,
		`DELETE FROM custom_blocks WHERE route_id IS NOT NULL AND route_id NOT IN (SELECT id FROM routes)`,
		`DELETE FROM basic_auth_users WHERE group_id NOT IN (SELECT id FROM basic_auth_groups)`,
		`DELETE FROM user_permissions WHERE user_id NOT IN (SELECT id FROM users)`,
		`DELETE FROM user_access WHERE user_id NOT IN (SELECT id FROM users)`,
	}
	for _, l := range hostLinks {
		stmts = append(stmts, fmt.Sprintf(`UPDATE hosts SET %[1]s = NULL, pending = 1 WHERE %[1]s IS NOT NULL AND %[1]s NOT IN (SELECT id FROM %[2]s)`, l[0], l[1]))
	}
	return execAll(ctx, x, stmts...)
}

// v4: hosts link to forward auth providers, basic auth groups and access lists with
// foreign keys (ON DELETE SET NULL), and a route's custom blocks go with the route.
// SQLite can only add foreign keys by rebuilding the table.
func migrateForeignKeys(ctx context.Context, tx *sql.Tx) error {
	if err := cleanOrphans(ctx, tx); err != nil {
		return err
	}
	var hostFKs []string
	for _, l := range hostLinks {
		hostFKs = append(hostFKs, fmt.Sprintf("FOREIGN KEY (%s) REFERENCES %s(id) ON DELETE SET NULL", l[0], l[1]))
	}
	if err := rebuildWithForeignKeys(ctx, tx, "hosts", hostFKs); err != nil {
		return err
	}
	if err := rebuildWithForeignKeys(ctx, tx, "custom_blocks",
		[]string{"FOREIGN KEY (route_id) REFERENCES routes(id) ON DELETE CASCADE"}); err != nil {
		return err
	}
	return execAll(ctx, tx,
		`CREATE INDEX IF NOT EXISTS idx_hosts_forward_auth ON hosts(forward_auth_id)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_basic_auth ON hosts(basic_auth_group_id)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_access_list ON hosts(access_list_id)`,
	)
}

var createTableRe = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?("[^"]+"|` + "`[^`]+`" + `|\[[^\]]+\]|\w+)\s*\(`)

// rebuildWithForeignKeys recreates a table from its own DDL plus the given table
// constraints, keeping column order, data, indexes and triggers. Foreign key
// enforcement must be off. Constraints already in the DDL are not added again.
func rebuildWithForeignKeys(ctx context.Context, tx *sql.Tx, table string, fks []string) error {
	var ddl string
	if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&ddl); err != nil {
		return fmt.Errorf("read %s schema: %w", table, err)
	}
	norm := strings.Join(strings.Fields(strings.ToLower(ddl)), " ")
	var add []string
	for _, fk := range fks {
		if !strings.Contains(norm, strings.ToLower(fk)) {
			add = append(add, fk)
		}
	}
	if len(add) == 0 {
		return nil
	}
	loc := createTableRe.FindStringIndex(ddl)
	end := strings.LastIndex(ddl, ")")
	if loc == nil || end < loc[1] {
		return fmt.Errorf("unexpected %s schema: %s", table, ddl)
	}
	tmp := table + "__rebuild"
	newDDL := `CREATE TABLE ` + quoteIdent(tmp) + ` (` + strings.TrimRight(ddl[loc[1]:end], " \t\r\n") +
		",\n\t" + strings.Join(add, ",\n\t") + "\n)" + ddl[end+1:]

	// Indexes and triggers go with the old table; recreate them afterwards.
	rows, err := tx.QueryContext(ctx, `SELECT sql FROM sqlite_master WHERE type IN ('index','trigger') AND tbl_name=? AND sql IS NOT NULL`, table)
	if err != nil {
		return err
	}
	var extra []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return err
		}
		extra = append(extra, s)
	}
	rows.Close()

	stmts := []string{
		`DROP TABLE IF EXISTS ` + quoteIdent(tmp),
		newDDL,
		`INSERT INTO ` + quoteIdent(tmp) + ` SELECT * FROM ` + quoteIdent(table),
		`DROP TABLE ` + quoteIdent(table),
		`ALTER TABLE ` + quoteIdent(tmp) + ` RENAME TO ` + quoteIdent(table),
	}
	stmts = append(stmts, extra...)
	if err := execAll(ctx, tx, stmts...); err != nil {
		return fmt.Errorf("rebuild %s: %w", table, err)
	}
	return nil
}

func execAll(ctx context.Context, x execer, stmts ...string) error {
	for _, s := range stmts {
		if _, err := x.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("%w (in: %.80s)", err, strings.Join(strings.Fields(s), " "))
		}
	}
	return nil
}

// PruneAuditLogs deletes audit log entries older than before.
func (db *DB) PruneAuditLogs(before time.Time) (int64, error) {
	res, err := db.conn.Exec(`DELETE FROM audit_logs WHERE created_at < ?`, before.UTC().Format("2006-01-02 15:04:05"))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// migrateHealthModes fits saved health checks to the check types each host kind allows
// (v2026.12.02): layer 4 TCP hosts can't use HTTP checks (TCP connect instead), layer 4
// UDP hosts only "off" or L4 passive (others inherit, which is off), and an HTTP active
// check without a path gets the old global HTTP check path, now required per host.
func migrateHealthModes(ctx context.Context, tx *sql.Tx) error {
	path := "/"
	var gsJSON sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT health_settings FROM global_settings WHERE id = 1`).Scan(&gsJSON); err == nil && gsJSON.String != "" {
		var gs map[string]any
		if json.Unmarshal([]byte(gsJSON.String), &gs) == nil {
			if p, _ := gs["http_path"].(string); strings.TrimSpace(p) != "" {
				path = strings.TrimSpace(p)
				if !strings.HasPrefix(path, "/") {
					path = "/" + path
				}
			}
		}
	}
	fix := func(table, kind string, id int64, raw string) error {
		if strings.TrimSpace(raw) == "" {
			return nil
		}
		var hh map[string]any
		if json.Unmarshal([]byte(raw), &hh) != nil {
			return nil
		}
		mode, _ := hh["mode"].(string)
		target, _ := hh["target"].(string)
		newMode := mode
		switch kind {
		case "l4_udp":
			if mode != "" && mode != "off" && mode != "l4_passive" {
				newMode = ""
			}
		case "l4_tcp":
			if mode == "http" || mode == "http_passive" {
				newMode = "tcp"
			}
		default:
			if mode == "l4_passive" {
				newMode = ""
			}
		}
		changed := newMode != mode
		hh["mode"] = newMode
		if newMode == "http" && strings.TrimSpace(target) == "" {
			hh["target"], changed = path, true
		}
		if !changed {
			return nil
		}
		b, err := json.Marshal(hh)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE `+table+` SET health_config = ? WHERE id = ?`, string(b), id)
		return err
	}
	type row struct {
		id         int64
		kind, conf string
	}
	collect := func(q string, kindOf func(typ, proto string) string) ([]row, error) {
		rows, err := tx.QueryContext(ctx, q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []row
		for rows.Next() {
			var r row
			var typ, proto string
			if err := rows.Scan(&r.id, &typ, &proto, &r.conf); err != nil {
				return nil, err
			}
			r.kind = kindOf(typ, proto)
			out = append(out, r)
		}
		return out, rows.Err()
	}
	hosts, err := collect(`SELECT id, type, COALESCE(l4_protocol, ''), COALESCE(health_config, '') FROM hosts`, func(typ, proto string) string {
		if typ != "l4" {
			return "http"
		}
		if strings.EqualFold(strings.TrimSpace(proto), "udp") {
			return "l4_udp"
		}
		return "l4_tcp"
	})
	if err != nil {
		return err
	}
	for _, r := range hosts {
		if err := fix("hosts", r.kind, r.id, r.conf); err != nil {
			return err
		}
	}
	routes, err := collect(`SELECT id, type, '', COALESCE(health_config, '') FROM routes`, func(typ, _ string) string { return "route_" + typ })
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.kind == "route_reverse_proxy" {
			if err := fix("routes", "route", r.id, r.conf); err != nil {
				return err
			}
		}
	}
	return nil
}

// migrateBypassPaths replaces each host's "bypass paths" (paths that skip sign-in) with
// routes of type "inherit" at the top of the host's routes: they serve the host's target
// with the host's access control minus the sign-in, which is what the bypass did.
func migrateBypassPaths(ctx context.Context, tx *sql.Tx) error {
	type hostRow struct {
		id                         int64
		bypass                     string
		fa, ba                     sql.NullInt64
		lan, ipNot, f2b, cs        bool
		ipType, ipVals, geo, geoCC string
		f2bFile, threat, rl        string
		acl, pol                   sql.NullInt64
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, auth_bypass_paths, forward_auth_id, basic_auth_group_id, lan_only, ip_match_not,
		fail2ban_enabled, crowdsec_enabled, ip_match_type, ip_match_values, geoip_mode, geoip_countries, fail2ban_file,
		threat_config, ratelimit_config, access_list_id, security_policy_id FROM hosts WHERE TRIM(auth_bypass_paths) <> ''`)
	if err != nil {
		return err
	}
	var hosts []hostRow
	for rows.Next() {
		var h hostRow
		if err := rows.Scan(&h.id, &h.bypass, &h.fa, &h.ba, &h.lan, &h.ipNot, &h.f2b, &h.cs, &h.ipType, &h.ipVals, &h.geo, &h.geoCC,
			&h.f2bFile, &h.threat, &h.rl, &h.acl, &h.pol); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, h := range hosts {
		paths := strings.Fields(strings.ReplaceAll(h.bypass, ",", " "))
		if len(paths) > 0 && (h.fa.Valid || h.ba.Valid || h.pol.Valid) {
			acc := map[string]any{
				"forward_auth_id": nil, "auth_bypass_paths": "", "basic_auth_group_id": nil, "security_policy_id": nil,
				"lan_only": h.lan, "ip_match_type": h.ipType, "ip_match_not": h.ipNot, "ip_match_values": h.ipVals,
				"geoip_mode": h.geo, "geoip_countries": h.geoCC, "fail2ban_enabled": h.f2b, "fail2ban_file": h.f2bFile,
				"crowdsec_enabled": h.cs, "access_list_id": nil,
			}
			if h.acl.Valid {
				acc["access_list_id"] = h.acl.Int64
			}
			var threat, rl any
			if json.Unmarshal([]byte(h.threat), &threat) == nil {
				acc["threat"] = threat
			}
			if json.Unmarshal([]byte(h.rl), &rl) == nil {
				acc["rate_limit"] = rl
			}
			accJSON, _ := json.Marshal(acc)
			// Before the host's existing routes, in the order they were listed.
			if _, err := tx.ExecContext(ctx, `UPDATE routes SET sort_order = sort_order + ? WHERE host_id = ?`, len(paths), h.id); err != nil {
				return err
			}
			for i, p := range paths {
				if _, err := tx.ExecContext(ctx, `INSERT INTO routes (host_id, path_matcher, type, dest_scheme, sort_order, access_override, access, notes)
					VALUES (?, ?, 'inherit', 'http', ?, 1, ?, ?)`, h.id, p, i, string(accJSON), "Was a sign-in bypass path of this host"); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET auth_bypass_paths = '', pending = 1 WHERE id = ?`, h.id); err != nil {
			return err
		}
	}
	return nil
}

// migrateCaddyMemLimit adds Caddy's memory limit (GOMEMLIMIT) to the supervision settings.
func migrateCaddyMemLimit(_ context.Context, tx *sql.Tx) error {
	return addColumnIfMissing(tx, "global_settings", "caddy_mem_limit", "TEXT NOT NULL DEFAULT ''")
}

// v29: one switch for Caddy's log file becomes a format for its messages and one for its
// requests. Both were in the file, so both stay on where it was on. (The tunnel's switch is
// part of its JSON settings: see TunnelSettings.Normalized.)
func migrateLogFormats(ctx context.Context, tx *sql.Tx) error {
	for col, def := range map[string]string{"caddy_app_log": "off", "caddy_access_log": "off", "cmddy_log": ""} {
		if err := addColumnIfMissing(tx, "global_settings", col, "TEXT NOT NULL DEFAULT '"+def+"'"); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE global_settings SET caddy_app_log = 'standard', caddy_access_log = 'standard' WHERE caddy_log_file = 1`)
	return err
}
