package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

var errLocalDNSServerNotFound = errors.New("local DNS server not found")

// IsLocalDNSServerNotFound reports whether err means the server does not exist.
func IsLocalDNSServerNotFound(err error) bool { return errors.Is(err, errLocalDNSServerNotFound) }

// LocalDNSSettings returns the shared LAN address settings.
func (db *DB) LocalDNSSettings() (models.LocalDNSSettings, error) {
	var s models.LocalDNSSettings
	err := db.conn.QueryRow(`SELECT ip_mode, ipv4, ipv6 FROM localdns_settings WHERE id = 1`).Scan(&s.IPMode, &s.IPv4, &s.IPv6)
	return s, err
}

// SaveLocalDNSSettings replaces the shared LAN address settings.
func (db *DB) SaveLocalDNSSettings(s models.LocalDNSSettings) error {
	_, err := db.conn.Exec(`UPDATE localdns_settings SET ip_mode = ?, ipv4 = ?, ipv6 = ? WHERE id = 1`, s.IPMode, s.IPv4, s.IPv6)
	return err
}

// localDNSServerHosts returns every server's host filter list, keyed by server ID.
func (db *DB) localDNSServerHosts() (map[string][]int64, error) {
	rows, err := db.conn.Query(`SELECT f.server_id, f.host_id FROM localdns_server_hosts f JOIN hosts h ON h.id = f.host_id ORDER BY h.name, h.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]int64{}
	for rows.Next() {
		var sid string
		var id int64
		if err := rows.Scan(&sid, &id); err != nil {
			return nil, err
		}
		out[sid] = append(out[sid], id)
	}
	return out, rows.Err()
}

func withHostIDs(s models.LocalDNSServer, m map[string][]int64) models.LocalDNSServer {
	s.HostIDs = m[s.ID]
	if s.HostIDs == nil {
		s.HostIDs = []int64{}
	}
	return s
}

const localDNSServerCols = `id, name, provider, enabled, url, config, ipv4, ipv6, notes, host_mode, interval_seconds, sync_on_apply, last_sync_at, last_error`

func (db *DB) scanLocalDNSServer(sc interface{ Scan(...any) error }) (models.LocalDNSServer, error) {
	var s models.LocalDNSServer
	var cfg string
	var last int64
	if err := sc.Scan(&s.ID, &s.Name, &s.Provider, &s.Enabled, &s.URL, &cfg, &s.IPv4, &s.IPv6, &s.Notes, &s.HostMode, &s.IntervalSeconds, &s.SyncOnApply, &last, &s.LastErr); err != nil {
		return s, err
	}
	s.Config = map[string]string{}
	if raw, err := db.open(cfg); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &s.Config)
	}
	if last > 0 {
		t := time.Unix(last, 0)
		s.LastSync = &t
	}
	return s, nil
}

// ListLocalDNSServers returns every server, secrets included, in display order.
func (db *DB) ListLocalDNSServers() ([]models.LocalDNSServer, error) {
	rows, err := db.conn.Query(`SELECT ` + localDNSServerCols + ` FROM localdns_servers ORDER BY sort, created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.LocalDNSServer{}
	for rows.Next() {
		s, err := db.scanLocalDNSServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	hosts, err := db.localDNSServerHosts()
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i] = withHostIDs(out[i], hosts)
		if out[i].Wildcards, err = db.localDNSServerWildcards(out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetLocalDNSServer returns one server, secrets included.
func (db *DB) GetLocalDNSServer(id string) (models.LocalDNSServer, error) {
	s, err := db.scanLocalDNSServer(db.conn.QueryRow(`SELECT `+localDNSServerCols+` FROM localdns_servers WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return s, errLocalDNSServerNotFound
	}
	if err != nil {
		return s, err
	}
	if s.Wildcards, err = db.localDNSServerWildcards(id); err != nil {
		return s, err
	}
	hosts, err := db.localDNSServerHosts()
	return withHostIDs(s, hosts), err
}

func (db *DB) localDNSServerWildcards(id string) ([]string, error) {
	rows, err := db.conn.Query(`SELECT hostname FROM localdns_server_wildcards WHERE server_id = ? ORDER BY hostname`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SaveLocalDNSServer creates (empty ID) or updates a server; credentials are sealed.
func (db *DB) SaveLocalDNSServer(s models.LocalDNSServer) (models.LocalDNSServer, error) {
	if s.ID == "" {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		s.ID = "ld" + hex.EncodeToString(b)
	}
	cfg, err := db.sealJSON(s.Config)
	if err != nil {
		return s, err
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return s, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO localdns_servers (id, name, provider, enabled, url, config, ipv4, ipv6, notes, host_mode, interval_seconds, sync_on_apply, sort, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(sort), 0) + 1 FROM localdns_servers), ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, provider = excluded.provider, enabled = excluded.enabled, url = excluded.url,
			config = excluded.config, ipv4 = excluded.ipv4, ipv6 = excluded.ipv6, notes = excluded.notes,
			host_mode = excluded.host_mode, interval_seconds = excluded.interval_seconds, sync_on_apply = excluded.sync_on_apply`,
		s.ID, s.Name, s.Provider, s.Enabled, s.URL, cfg, s.IPv4, s.IPv6, s.Notes, s.HostMode, s.IntervalSeconds, s.SyncOnApply, time.Now().Unix()); err != nil {
		return s, err
	}
	if _, err := tx.Exec(`DELETE FROM localdns_server_hosts WHERE server_id = ?`, s.ID); err != nil {
		return s, err
	}
	for _, id := range s.HostIDs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO localdns_server_hosts (server_id, host_id) SELECT ?, id FROM hosts WHERE id = ?`, s.ID, id); err != nil {
			return s, err
		}
	}
	if _, err := tx.Exec(`DELETE FROM localdns_server_wildcards WHERE server_id = ?`, s.ID); err != nil {
		return s, err
	}
	for _, n := range s.Wildcards {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO localdns_server_wildcards (server_id, hostname) VALUES (?, ?)`, s.ID, n); err != nil {
			return s, err
		}
	}
	if err := tx.Commit(); err != nil {
		return s, err
	}
	return db.GetLocalDNSServer(s.ID)
}

// DeleteLocalDNSServer removes a server; its ledger rows go with it.
func (db *DB) DeleteLocalDNSServer(id string) error {
	res, err := db.conn.Exec(`DELETE FROM localdns_servers WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errLocalDNSServerNotFound
	}
	return nil
}

// DeleteLocalDNSServerWildcard unpicks a wildcard name of a server.
func (db *DB) DeleteLocalDNSServerWildcard(serverID, hostname string) error {
	_, err := db.conn.Exec(`DELETE FROM localdns_server_wildcards WHERE server_id = ? AND hostname = ?`, serverID, hostname)
	return err
}

// SetLocalDNSServerStatus records the outcome of a server's last sync.
func (db *DB) SetLocalDNSServerStatus(id string, at time.Time, errText string) error {
	_, err := db.conn.Exec(`UPDATE localdns_servers SET last_sync_at = ?, last_error = ? WHERE id = ?`, at.Unix(), errText, id)
	return err
}

// LocalDNSRecords returns the records CMDdy created; serverID "" means every server.
func (db *DB) LocalDNSRecords(serverID string) ([]models.LocalDNSRecord, error) {
	q := `SELECT r.server_id, s.name, r.hostname, r.rtype, r.value, r.remote_id, r.created_at
		FROM localdns_records r JOIN localdns_servers s ON s.id = r.server_id`
	args := []any{}
	if serverID != "" {
		q += ` WHERE r.server_id = ?`
		args = append(args, serverID)
	}
	rows, err := db.conn.Query(q+` ORDER BY r.hostname, s.name, r.rtype`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.LocalDNSRecord{}
	for rows.Next() {
		var r models.LocalDNSRecord
		var ts int64
		if err := rows.Scan(&r.ServerID, &r.Server, &r.Hostname, &r.Type, &r.Value, &r.RemoteID, &ts); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(ts, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutLocalDNSRecord records (or updates) a record CMDdy created.
func (db *DB) PutLocalDNSRecord(r models.LocalDNSRecord) error {
	_, err := db.conn.Exec(`INSERT INTO localdns_records (server_id, hostname, rtype, value, remote_id, created_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(server_id, hostname, rtype) DO UPDATE SET value = excluded.value, remote_id = excluded.remote_id`,
		r.ServerID, r.Hostname, r.Type, r.Value, r.RemoteID, time.Now().Unix())
	return err
}

// DeleteLocalDNSRecord forgets a record CMDdy created.
func (db *DB) DeleteLocalDNSRecord(serverID, hostname, rtype string) error {
	_, err := db.conn.Exec(`DELETE FROM localdns_records WHERE server_id = ? AND hostname = ? AND rtype = ?`, serverID, hostname, rtype)
	return err
}

// migrateLocalDNS (v12) adds the Local DNS sync tables: shared settings, the host
// filter list, the servers and the ledger of records CMDdy created on them.
func migrateLocalDNS(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS localdns_settings (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			ip_mode TEXT NOT NULL DEFAULT 'auto' CHECK (ip_mode IN ('auto', 'manual')),
			ipv4 TEXT NOT NULL DEFAULT '',
			ipv6 TEXT NOT NULL DEFAULT '',
			host_mode TEXT NOT NULL DEFAULT 'exclude' CHECK (host_mode IN ('include', 'exclude')),
			interval_seconds INTEGER NOT NULL DEFAULT 900,
			sync_on_apply INTEGER NOT NULL DEFAULT 1
		)`,
		`INSERT OR IGNORE INTO localdns_settings (id) VALUES (1)`,
		`CREATE TABLE IF NOT EXISTS localdns_host_filter (
			host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS localdns_servers (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			provider TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			url TEXT NOT NULL DEFAULT '',
			config TEXT NOT NULL DEFAULT '',
			ipv4 TEXT NOT NULL DEFAULT '',
			ipv6 TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			sort INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL DEFAULT 0,
			last_sync_at INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS localdns_records (
			server_id TEXT NOT NULL REFERENCES localdns_servers(id) ON DELETE CASCADE,
			hostname TEXT NOT NULL,
			rtype TEXT NOT NULL CHECK (rtype IN ('A', 'AAAA')),
			value TEXT NOT NULL,
			remote_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (server_id, hostname, rtype)
		)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// migrateLocalDNSPerServer (v14) moves host selection and the schedule from the
// shared settings onto each server: every existing server gets the old values.
func migrateLocalDNSPerServer(ctx context.Context, tx *sql.Tx) error {
	for col, def := range map[string]string{
		"host_mode":        `TEXT NOT NULL DEFAULT 'exclude' CHECK (host_mode IN ('include', 'exclude'))`,
		"interval_seconds": `INTEGER NOT NULL DEFAULT 900`,
		"sync_on_apply":    `INTEGER NOT NULL DEFAULT 1`,
	} {
		if err := addColumnIfMissing(tx, "localdns_servers", col, def); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS localdns_server_hosts (
			server_id TEXT NOT NULL REFERENCES localdns_servers(id) ON DELETE CASCADE,
			host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
			PRIMARY KEY (server_id, host_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_localdns_server_hosts_host ON localdns_server_hosts(host_id)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	old, err := tableHasColumn(tx, "localdns_settings", "host_mode")
	if err != nil {
		return err
	}
	if old {
		if _, err := tx.ExecContext(ctx, `UPDATE localdns_servers SET
			host_mode = (SELECT host_mode FROM localdns_settings WHERE id = 1),
			interval_seconds = (SELECT interval_seconds FROM localdns_settings WHERE id = 1),
			sync_on_apply = (SELECT sync_on_apply FROM localdns_settings WHERE id = 1)
			WHERE EXISTS (SELECT 1 FROM localdns_settings WHERE id = 1)`); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS localdns_host_filter (host_id INTEGER PRIMARY KEY)`,
		`INSERT OR IGNORE INTO localdns_server_hosts (server_id, host_id) SELECT s.id, f.host_id FROM localdns_servers s CROSS JOIN localdns_host_filter f JOIN hosts h ON h.id = f.host_id`,
		`DROP TABLE localdns_host_filter`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	for col, q := range map[string]string{
		"host_mode":        `ALTER TABLE localdns_settings DROP COLUMN host_mode`,
		"interval_seconds": `ALTER TABLE localdns_settings DROP COLUMN interval_seconds`,
		"sync_on_apply":    `ALTER TABLE localdns_settings DROP COLUMN sync_on_apply`,
	} {
		ok, err := tableHasColumn(tx, "localdns_settings", col)
		if err != nil {
			return err
		}
		if ok {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
	}
	return nil
}

// migrateLocalDNSWildcards (v27) adds the wildcard names picked for each server.
func migrateLocalDNSWildcards(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS localdns_server_wildcards (
		server_id TEXT NOT NULL REFERENCES localdns_servers(id) ON DELETE CASCADE,
		hostname TEXT NOT NULL,
		PRIMARY KEY (server_id, hostname)
	)`)
	return err
}

func tableHasColumn(tx *sql.Tx, table, col string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, col).Scan(&n)
	return n > 0, err
}
