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

// LocalDNSSettings returns the shared sync settings and the host filter list.
func (db *DB) LocalDNSSettings() (models.LocalDNSSettings, error) {
	s := models.LocalDNSSettings{HostIDs: []int64{}}
	err := db.conn.QueryRow(`SELECT ip_mode, ipv4, ipv6, host_mode, interval_seconds, sync_on_apply FROM localdns_settings WHERE id = 1`).
		Scan(&s.IPMode, &s.IPv4, &s.IPv6, &s.HostMode, &s.IntervalSeconds, &s.SyncOnApply)
	if err != nil {
		return s, err
	}
	rows, err := db.conn.Query(`SELECT f.host_id FROM localdns_host_filter f JOIN hosts h ON h.id = f.host_id ORDER BY h.name, h.id`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return s, err
		}
		s.HostIDs = append(s.HostIDs, id)
	}
	return s, rows.Err()
}

// SaveLocalDNSSettings replaces the sync settings and host filter list.
func (db *DB) SaveLocalDNSSettings(s models.LocalDNSSettings) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE localdns_settings SET ip_mode = ?, ipv4 = ?, ipv6 = ?, host_mode = ?, interval_seconds = ?, sync_on_apply = ? WHERE id = 1`,
		s.IPMode, s.IPv4, s.IPv6, s.HostMode, s.IntervalSeconds, s.SyncOnApply); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM localdns_host_filter`); err != nil {
		return err
	}
	for _, id := range s.HostIDs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO localdns_host_filter (host_id) SELECT id FROM hosts WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const localDNSServerCols = `id, name, provider, enabled, url, config, ipv4, ipv6, notes, last_sync_at, last_error`

func (db *DB) scanLocalDNSServer(sc interface{ Scan(...any) error }) (models.LocalDNSServer, error) {
	var s models.LocalDNSServer
	var cfg string
	var last int64
	if err := sc.Scan(&s.ID, &s.Name, &s.Provider, &s.Enabled, &s.URL, &cfg, &s.IPv4, &s.IPv6, &s.Notes, &last, &s.LastErr); err != nil {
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
	return out, rows.Err()
}

// GetLocalDNSServer returns one server, secrets included.
func (db *DB) GetLocalDNSServer(id string) (models.LocalDNSServer, error) {
	s, err := db.scanLocalDNSServer(db.conn.QueryRow(`SELECT `+localDNSServerCols+` FROM localdns_servers WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return s, errLocalDNSServerNotFound
	}
	return s, err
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
	if _, err := db.conn.Exec(`INSERT INTO localdns_servers (id, name, provider, enabled, url, config, ipv4, ipv6, notes, sort, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(sort), 0) + 1 FROM localdns_servers), ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, provider = excluded.provider, enabled = excluded.enabled, url = excluded.url,
			config = excluded.config, ipv4 = excluded.ipv4, ipv6 = excluded.ipv6, notes = excluded.notes`,
		s.ID, s.Name, s.Provider, s.Enabled, s.URL, cfg, s.IPv4, s.IPv6, s.Notes, time.Now().Unix()); err != nil {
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
