package database

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Restoring chosen parts of a full backup, which may come from another kind of system.
//
// The backup's database is opened with New first, which upgrades it to this version's
// schema. PrepareRestore then encrypts its secrets with this installation's key and moves
// paths to this data directory, and RestoreParts copies the chosen parts over.

// Restore parts.
const (
	PartHosts         = "hosts"
	PartThreats       = "threats"
	PartCertificates  = "certificates"
	PartTunnels       = "tunnels"
	PartDNS           = "dns"
	PartNotifications = "notifications"
	PartErrorPages    = "error_pages"
	PartMonitoring    = "monitoring"
	PartCaddy         = "caddy"
	PartPorts         = "ports"
	PartUsers         = "users"
	PartStatistics    = "statistics"
	PartPlugins       = "plugins"
	PartGeoIP         = "geoip"
)

// RestorePart is what one part of a backup covers: whole tables, and columns of the
// single global_settings row.
type RestorePart struct {
	Tables   []string
	Settings []string
}

// RestoreParts lists every part kept in the database. Each table and settings column
// belongs to one part or to restoreSkipped (checked by a test).
var RestoreParts = map[string]RestorePart{
	PartHosts: {
		Tables: []string{"hosts", "routes", "custom_blocks", "templates", "access_lists", "forward_auth_providers", "basic_auth_groups", "basic_auth_users",
			"host_client_auth", "host_client_auth_users", "host_client_auth_groups", "host_client_auth_certs"},
		Settings: []string{"security_config"},
	},
	PartThreats: {
		Tables: []string{"bans", "waf_exclusions"},
		Settings: []string{"threat_settings", "fail2ban_file", "fail2ban_all_hosts", "crowdsec_all_hosts", "crowdsec_api_url", "crowdsec_api_key",
			"crowdsec_ticker_interval", "appsec_all_hosts", "appsec_url", "appsec_fail_open", "geoip_mode", "geoip_countries", "waf_settings", "ratelimit_settings"},
	},
	PartCertificates: {
		Tables:   []string{"tls_config", "tls_resolvers", "wildcard_certs", "custom_certs", "dns_providers", "client_cas", "client_certs"},
		Settings: []string{"client_certs_enabled", "client_cert_days"},
	},
	PartTunnels: {
		Tables:   []string{"wg_interface", "wg_agents", "tunnel_forwards", "tunnel_forward_agents"},
		Settings: []string{"tunnel_settings"},
	},
	PartDNS: {
		Tables: []string{"localdns_settings", "localdns_servers", "localdns_server_hosts", "localdns_server_wildcards", "localdns_records",
			"ddns_settings", "ddns_lookups", "ddns_updaters", "ddns_records", "ddns_ip_history"},
	},
	PartNotifications: {
		Tables:   []string{"notify_channels", "notify_channel_events"},
		Settings: []string{"notify_settings"},
	},
	PartErrorPages: {
		Tables:   []string{"error_pages", "error_page_settings"},
		Settings: []string{"unknown_host_action", "unknown_host_redirect_url", "unknown_host_html"},
	},
	PartMonitoring: {
		Settings: []string{"health_settings", "stats_settings", "reqlog_settings", "stats_api_settings", "status_page_settings"},
	},
	PartCaddy: {
		Settings: []string{"global_force_https", "trusted_proxies", "auto_start_caddy", "auto_restart_caddy", "restart_max_attempts",
			"restart_delay_seconds", "caddy_mem_limit", "caddy_log_file", "caddy_app_log", "caddy_access_log", "cmddy_log", "site_list_settings"},
	},
	PartPorts: {Settings: []string{"http_port", "https_port"}},
	PartUsers: {
		Tables: []string{"users", "user_groups", "user_permissions", "user_access", "user_totp", "passkey_users", "passkeys", "api_tokens",
			"dashboards", "dashboard_widgets", "dashboard_widget_settings"},
		Settings: []string{"sso_settings", "admin_theme", "admin_language"},
	},
	PartStatistics: {Tables: []string{"host_stats", "health_events"}},
	PartPlugins:    {Tables: []string{"caddy_plugins"}},
	PartGeoIP:      {Settings: []string{"geoip_db_path"}},
}

// restoreSkipped are the tables and settings columns that always stay as they are here:
// they describe this installation, not its configuration.
var restoreSkipped = RestorePart{
	Tables:   []string{"app_state", "sessions", "audit_logs", "host_applied", "notify_history", "global_settings"},
	Settings: []string{"id", "pending_reload", "caddy_binary", "storage_dir", "update_settings"},
}

// restoreParents are tables that rows of other parts point at, with the condition for a
// row f here and a row o of the other database, with the same id, to be the same record.
var restoreParents = map[string]string{
	"hosts":         "f.name = o.name OR (o.hostnames <> '' AND f.hostnames = o.hostnames)",
	"users":         "f.username = o.username",
	"user_groups":   "f.name = o.name",
	"client_certs":  "f.serial = o.serial",
	"dns_providers": "f.name = o.name AND f.provider = o.provider",
}

// restoreLinks are the columns that point at a table of another part. When only one of
// the two parts is restored, a link whose record is a different one here is dropped.
var restoreLinks = []struct {
	table, col, parent string
	unlink             bool // clear the column instead of deleting the row
}{
	{"localdns_server_hosts", "host_id", "hosts", false},
	{"host_stats", "host_id", "hosts", false},
	{"health_events", "host_id", "hosts", false},
	{"bans", "host_id", "hosts", false},
	{"waf_exclusions", "host_id", "hosts", false},
	{"host_applied", "host_id", "hosts", false},
	{"host_client_auth_users", "user_id", "users", false},
	{"host_client_auth_groups", "group_id", "user_groups", false},
	{"host_client_auth_certs", "cert_id", "client_certs", false},
	{"client_certs", "user_id", "users", true},
	{"ddns_updaters", "dns_provider_id", "dns_providers", true},
}

// RestoreOptions says what RestoreParts copies.
type RestoreOptions struct {
	Parts []string
	// KeepAccount is the config.yaml superuser when their two-factor sign-in, passkeys and
	// API tokens stay as they are here ("" = take the backup's).
	KeepAccount string
	// KeepDNSServers are Local DNS servers (ids) that stay as they are here.
	KeepDNSServers []string
	// KeepDNSSettings keeps this system's addresses for Local DNS.
	KeepDNSSettings bool
}

func (o RestoreOptions) tables() []string {
	var out []string
	for _, p := range o.Parts {
		for _, t := range RestoreParts[p].Tables {
			if t == "localdns_settings" && o.KeepDNSSettings {
				continue
			}
			out = append(out, t)
		}
	}
	return out
}

func (o RestoreOptions) settings() []string {
	var out []string
	for _, p := range o.Parts {
		out = append(out, RestoreParts[p].Settings...)
	}
	return out
}

// keep returns the condition for rows of table to be replaced ("" = all of them).
func (o RestoreOptions) keep(table string) string {
	switch table {
	case "user_totp", "passkey_users", "passkeys", "api_tokens":
		if o.KeepAccount != "" {
			return ` WHERE username <> ` + sqlString(o.KeepAccount)
		}
	case "localdns_servers", "localdns_server_hosts", "localdns_server_wildcards", "localdns_records":
		if len(o.KeepDNSServers) > 0 {
			col := "server_id"
			if table == "localdns_servers" {
				col = "id"
			}
			return ` WHERE ` + col + ` NOT IN (` + sqlStrings(o.KeepDNSServers) + `)`
		}
	}
	return ""
}

func sqlStrings(list []string) string {
	q := make([]string, len(list))
	for i, s := range list {
		q[i] = sqlString(s)
	}
	return strings.Join(q, ", ")
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
}

// columnsOf lists a table's columns in order (none when it doesn't exist).
func columnsOf(ctx context.Context, q queryer, schema, table string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `PRAGMA `+schema+`.table_info(`+quoteIdent(table)+`)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt interface{}
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// RowCount returns how many rows a table has.
func (db *DB) RowCount(table string) int {
	var n int
	_ = db.conn.QueryRow(`SELECT COUNT(*) FROM ` + quoteIdent(table)).Scan(&n)
	return n
}

// PauseSync turns off the SSH tunnel or port agents, Local DNS servers and Dynamic DNS
// updaters, so that two systems with the same settings don't compete.
func (db *DB) PauseSync() error {
	var raw string
	if err := db.conn.QueryRow(`SELECT tunnel_settings FROM global_settings WHERE id = 1`).Scan(&raw); err != nil {
		return err
	}
	if _, err := db.open(raw); err != nil {
		return err // reading them would give the defaults
	}
	s := db.GetTunnelSettings()
	s.Enabled = false
	if err := db.SaveTunnelSettingsQuiet(s); err != nil {
		return err
	}
	return execAll(context.Background(), db.conn, `UPDATE localdns_servers SET enabled = 0`, `UPDATE ddns_updaters SET enabled = 0`)
}

// MoveTunnelPorts points tunnel forwards that lead to the old main ports at the new ones.
func (db *DB) MoveTunnelPorts(oldHTTP, oldHTTPS, newHTTP, newHTTPS int) error {
	_, err := db.conn.Exec(`UPDATE tunnel_forwards SET local_port = CASE local_port WHEN ? THEN ? ELSE ? END
		WHERE local_port IN (?, ?) AND dest_host IN ('', '127.0.0.1', '::1', 'localhost')`, oldHTTP, newHTTP, newHTTPS, oldHTTP, oldHTTPS)
	return err
}

// SetMainPorts stores Caddy's main ports.
func (db *DB) SetMainPorts(httpPort, httpsPort int) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET http_port = ?, https_port = ? WHERE id = 1`, httpPort, httpsPort)
	return err
}

// PrepareRestore changes the backup's database db for a restore into dst: secrets of the
// chosen parts are encrypted with dst's key, and paths in the backup's data directory
// oldDir ("" = unknown) lead to newDir. db can't read those secrets afterwards.
func (db *DB) PrepareRestore(dst *DB, opt RestoreOptions, oldDir, newDir string) error {
	ctx := context.Background()
	for _, t := range opt.tables() {
		cols, err := columnsOf(ctx, db.conn, "main", t)
		if err != nil {
			return err
		}
		for _, c := range cols {
			if err := db.convertColumn(dst, t, c, oldDir, newDir); err != nil {
				return err
			}
		}
	}
	for _, c := range opt.settings() {
		if err := db.convertColumn(dst, "global_settings", c, oldDir, newDir); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) convertColumn(dst *DB, table, col, oldDir, newDir string) error {
	t, c := quoteIdent(table), quoteIdent(col)
	where := c + ` LIKE '` + sealedPrefix + `%'`
	forms := pathForms(oldDir)
	args := []interface{}{}
	for _, f := range forms {
		where += ` OR instr(` + c + `, ?) > 0`
		args = append(args, f)
	}
	rows, err := db.conn.Query(`SELECT rowid, `+c+` FROM `+t+` WHERE typeof(`+c+`) = 'text' AND (`+where+`)`, args...)
	if err != nil {
		return fmt.Errorf("read %s.%s: %w", table, col, err)
	}
	found := map[int64]string{}
	for rows.Next() {
		var id int64
		var v string
		if err := rows.Scan(&id, &v); err != nil {
			rows.Close()
			return err
		}
		found[id] = v
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for id, v := range found {
		plain, err := db.open(v)
		if err != nil {
			return fmt.Errorf("%s.%s: %w", table, col, err)
		}
		next := movePaths(plain, forms, newDir)
		if strings.HasPrefix(v, sealedPrefix) {
			if next, err = dst.seal(next); err != nil {
				return err
			}
		}
		if next == v {
			continue
		}
		if _, err := db.conn.Exec(`UPDATE `+t+` SET `+c+` = ? WHERE rowid = ?`, next, id); err != nil {
			return fmt.Errorf("write %s.%s: %w", table, col, err)
		}
	}
	return nil
}

// pathForms are the ways a data directory is written in stored settings: a Windows path
// also with forward slashes, and escaped in JSON.
func pathForms(dir string) []string {
	dir = strings.TrimRight(dir, `/\`)
	if len(dir) < 4 {
		return nil // unknown, or too short to tell from other text
	}
	if !strings.Contains(dir, `\`) {
		return []string{dir}
	}
	return []string{strings.ReplaceAll(dir, `\`, `\\`), dir, strings.ReplaceAll(dir, `\`, `/`)}
}

// movePaths replaces the directory written as one of forms by newDir in s. Longer names
// that only start with it (/var/lib/cmddy2) are left alone.
func movePaths(s string, forms []string, newDir string) string {
	newDir = strings.TrimRight(filepath.ToSlash(newDir), "/")
	name := func(c byte) bool {
		return c == '_' || c == '-' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	for _, old := range forms {
		var b strings.Builder
		for {
			i := strings.Index(s, old)
			if i < 0 {
				break
			}
			rest := s[i+len(old):]
			if (i > 0 && (name(s[i-1]) || s[i-1] == '/')) || (rest != "" && name(rest[0])) {
				b.WriteString(s[:i+len(old)])
				s = rest
				continue
			}
			end := strings.IndexAny(rest, "\"'`{} \t\r\n")
			if end < 0 {
				end = len(rest)
			}
			tail := rest[:end]
			if len(forms) > 1 { // a Windows path
				tail = strings.ReplaceAll(strings.ReplaceAll(tail, `\\`, `/`), `\`, `/`)
			}
			b.WriteString(s[:i] + newDir + tail)
			s = rest[end:]
		}
		b.WriteString(s)
		s = b.String()
	}
	return s
}

// RestoreParts replaces the chosen parts with those of the prepared and closed backup
// database at path, in one transaction. Everything else stays, except links to records
// that are gone. Hosts are marked pending; nothing reaches Caddy until it is applied.
func (db *DB) RestoreParts(path string, opt RestoreOptions) error {
	ctx := context.Background()
	c, err := db.conn.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `ATTACH DATABASE `+sqlString(path)+` AS snap`); err != nil {
		return err
	}
	defer func() { _, _ = c.ExecContext(ctx, `DETACH DATABASE snap`) }()
	if _, err := c.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() { _, _ = c.ExecContext(ctx, `PRAGMA foreign_keys = ON`) }()
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Triggers react to people deleting records (a deleted user's certificates are
	// revoked), which this is not.
	triggers, err := takeTriggers(ctx, tx)
	if err != nil {
		return err
	}
	for p := range restoreParents {
		if err := execAll(ctx, tx, `CREATE TEMP TABLE `+quoteIdent("before_"+p)+` AS SELECT * FROM main.`+quoteIdent(p)); err != nil {
			return err
		}
	}
	tables := opt.tables()
	for _, t := range tables {
		if err := copyTable(ctx, tx, t, opt.keep(t)); err != nil {
			return fmt.Errorf("restore %s: %w", t, err)
		}
	}
	if err := copySettings(ctx, tx, opt.settings()); err != nil {
		return fmt.Errorf("restore settings: %w", err)
	}
	if err := fixLinks(ctx, tx, tables, opt); err != nil {
		return err
	}
	if slices.Contains(tables, "users") {
		// A session's user id may now be someone else's.
		if err := execAll(ctx, tx, `DELETE FROM sessions WHERE user_id <> 0`); err != nil {
			return err
		}
	}
	if err := cleanOrphans(ctx, tx); err != nil {
		return err
	}
	if err := cleanClientAuthOrphans(ctx, tx); err != nil {
		return err
	}
	stmts := []string{`DELETE FROM notify_history WHERE channel_id NOT IN (SELECT id FROM notify_channels)`,
		`UPDATE global_settings SET pending_reload = 1 WHERE id = 1`}
	if slices.Contains(tables, "hosts") {
		stmts = append(stmts, `UPDATE hosts SET pending = 1`)
	}
	for p := range restoreParents {
		stmts = append(stmts, `DROP TABLE temp.`+quoteIdent("before_"+p))
	}
	if err := execAll(ctx, tx, append(stmts, triggers...)...); err != nil {
		return err
	}
	if err := foreignKeyCheck(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// takeTriggers drops all triggers and returns the statements that create them again.
func takeTriggers(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, sql FROM main.sqlite_master WHERE type = 'trigger'`)
	if err != nil {
		return nil, err
	}
	var drop, create []string
	for rows.Next() {
		var name, ddl string
		if err := rows.Scan(&name, &ddl); err != nil {
			rows.Close()
			return nil, err
		}
		drop, create = append(drop, `DROP TRIGGER main.`+quoteIdent(name)), append(create, ddl)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return create, execAll(ctx, tx, drop...)
}

// commonColumns lists the columns a table has in both databases, quoted.
func commonColumns(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	theirs, err := columnsOf(ctx, tx, "snap", table)
	if err != nil {
		return nil, err
	}
	ours, err := columnsOf(ctx, tx, "main", table)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, col := range ours {
		if slices.Contains(theirs, col) {
			out = append(out, quoteIdent(col))
		}
	}
	return out, nil
}

// copyTable replaces a table's rows, or only those that match where.
func copyTable(ctx context.Context, tx *sql.Tx, table, where string) error {
	cols, err := commonColumns(ctx, tx, table)
	if err != nil {
		return err
	}
	if len(cols) == 0 {
		return nil // not in this backup
	}
	insert := `INSERT INTO main.`
	if where != "" && (table == "passkeys" || table == "api_tokens") {
		// Rows that stay may have the same id. Nothing refers to these ids.
		cols = slices.DeleteFunc(cols, func(c string) bool { return c == quoteIdent("id") })
		insert = `INSERT OR IGNORE INTO main.`
	}
	t, list := quoteIdent(table), strings.Join(cols, ", ")
	return execAll(ctx, tx, `DELETE FROM main.`+t+where, insert+t+` (`+list+`) SELECT `+list+` FROM snap.`+t+where)
}

func copySettings(ctx context.Context, tx *sql.Tx, cols []string) error {
	common, err := commonColumns(ctx, tx, "global_settings")
	if err != nil {
		return err
	}
	var set []string
	for _, col := range cols {
		if q := quoteIdent(col); slices.Contains(common, q) {
			set = append(set, q+` = (SELECT `+q+` FROM snap.global_settings WHERE id = 1)`)
		}
	}
	if len(set) == 0 {
		return nil
	}
	return execAll(ctx, tx, `UPDATE main.global_settings SET `+strings.Join(set, ", ")+` WHERE id = 1`)
}

// fixLinks applies restoreLinks after the chosen tables were copied.
func fixLinks(ctx context.Context, tx *sql.Tx, tables []string, opt RestoreOptions) error {
	drop := func(table, col, parent, rowsWhere string, fromBackup, unlink bool) error {
		origin := `temp.` + quoteIdent("before_"+parent)
		if fromBackup {
			origin = `snap.` + quoteIdent(parent)
		}
		t := `main.` + quoteIdent(table)
		where := ` WHERE ` + col + ` IS NOT NULL AND ` + col + ` <> 0` + rowsWhere +
			` AND ` + col + ` NOT IN (SELECT o.id FROM ` + origin + ` o JOIN main.` + quoteIdent(parent) + ` f ON f.id = o.id AND (` + restoreParents[parent] + `))`
		if !unlink {
			return execAll(ctx, tx, `DELETE FROM `+t+where)
		}
		if table == "client_certs" && !fromBackup {
			// These certificates' owners no longer exist here, as if they were deleted.
			if err := execAll(ctx, tx, `UPDATE `+t+` SET revoked_at = CURRENT_TIMESTAMP, revoke_reason = 'user deleted'`+where+` AND revoked_at IS NULL`); err != nil {
				return err
			}
		}
		return execAll(ctx, tx, `UPDATE `+t+` SET `+col+` = NULL`+where)
	}
	for _, l := range restoreLinks {
		rows, parent := slices.Contains(tables, l.table), slices.Contains(tables, l.parent)
		if rows != parent {
			if err := drop(l.table, l.col, l.parent, "", rows, l.unlink); err != nil {
				return fmt.Errorf("links of %s: %w", l.table, err)
			}
		}
	}
	// The Local DNS servers that stay have picked hosts from before the restore.
	if len(opt.KeepDNSServers) > 0 && slices.Contains(tables, "localdns_server_hosts") {
		kept := ` AND server_id IN (` + sqlStrings(opt.KeepDNSServers) + `)`
		if slices.Contains(tables, "hosts") {
			return drop("localdns_server_hosts", "host_id", "hosts", kept, false, false)
		}
	}
	return nil
}
