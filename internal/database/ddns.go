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

var errDDNSNotFound = errors.New("not found")

// IsDDNSNotFound reports whether err means the lookup or updater does not exist.
func IsDDNSNotFound(err error) bool { return errors.Is(err, errDDNSNotFound) }

func newDDNSID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func (db *DB) openMap(sealed string) map[string]string {
	m := map[string]string{}
	if raw, err := db.open(sealed); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return m
}

// DDNSSettings returns the shared Dynamic DNS settings.
func (db *DB) DDNSSettings() (models.DDNSSettings, error) {
	var s models.DDNSSettings
	err := db.conn.QueryRow(`SELECT interval_seconds, drift_hours, cross_check, history_days FROM ddns_settings WHERE id = 1`).
		Scan(&s.IntervalSeconds, &s.DriftHours, &s.CrossCheck, &s.HistoryDays)
	return s, err
}

// SaveDDNSSettings saves the shared Dynamic DNS settings.
func (db *DB) SaveDDNSSettings(s models.DDNSSettings) error {
	_, err := db.conn.Exec(`UPDATE ddns_settings SET interval_seconds = ?, drift_hours = ?, cross_check = ?, history_days = ? WHERE id = 1`,
		s.IntervalSeconds, s.DriftHours, s.CrossCheck, s.HistoryDays)
	return err
}

const ddnsLookupCols = `id, name, kind, family, url, method, headers, body, extract, pattern, allow_internal, enabled, timeout_seconds`

func (db *DB) scanDDNSLookup(sc interface{ Scan(...any) error }) (models.DDNSLookup, error) {
	var l models.DDNSLookup
	var hdr string
	err := sc.Scan(&l.ID, &l.Name, &l.Kind, &l.Family, &l.URL, &l.Method, &hdr, &l.Body, &l.Extract, &l.Pattern, &l.AllowInternal, &l.Enabled, &l.Timeout)
	l.Headers = db.openMap(hdr)
	return l, err
}

// ListDDNSLookups returns the IP lookups in their order, secrets included.
func (db *DB) ListDDNSLookups() ([]models.DDNSLookup, error) {
	rows, err := db.conn.Query(`SELECT ` + ddnsLookupCols + ` FROM ddns_lookups ORDER BY sort, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DDNSLookup{}
	for rows.Next() {
		l, err := db.scanDDNSLookup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// GetDDNSLookup returns one IP lookup.
func (db *DB) GetDDNSLookup(id string) (models.DDNSLookup, error) {
	l, err := db.scanDDNSLookup(db.conn.QueryRow(`SELECT `+ddnsLookupCols+` FROM ddns_lookups WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return l, errDDNSNotFound
	}
	return l, err
}

// SaveDDNSLookup creates (empty ID) or updates an IP lookup.
func (db *DB) SaveDDNSLookup(l models.DDNSLookup) (models.DDNSLookup, error) {
	if l.ID == "" {
		l.ID = newDDNSID("lk")
	}
	hdr, err := db.sealJSON(l.Headers)
	if err != nil {
		return l, err
	}
	if _, err := db.conn.Exec(`INSERT INTO ddns_lookups (`+ddnsLookupCols+`, sort)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(sort), 0) + 1 FROM ddns_lookups))
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind, family = excluded.family, url = excluded.url,
			method = excluded.method, headers = excluded.headers, body = excluded.body, extract = excluded.extract,
			pattern = excluded.pattern, allow_internal = excluded.allow_internal, enabled = excluded.enabled,
			timeout_seconds = excluded.timeout_seconds`,
		l.ID, l.Name, l.Kind, l.Family, l.URL, l.Method, hdr, l.Body, l.Extract, l.Pattern, l.AllowInternal, l.Enabled, l.Timeout); err != nil {
		return l, err
	}
	return db.GetDDNSLookup(l.ID)
}

// DeleteDDNSLookup removes an IP lookup; updaters that used it go back to the lookup order.
func (db *DB) DeleteDDNSLookup(id string) error {
	res, err := db.conn.Exec(`DELETE FROM ddns_lookups WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errDDNSNotFound
	}
	return nil
}

// MoveDDNSLookups sets the lookup order to ids.
func (db *DB) MoveDDNSLookups(ids []string) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, id := range ids {
		if _, err := tx.Exec(`UPDATE ddns_lookups SET sort = ? WHERE id = ?`, i+1, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const ddnsUpdaterCols = `u.id, u.name, u.enabled, u.method, COALESCE(u.dns_provider_id, 0), u.provider, u.config, u.zone, u.ttl,
	COALESCE(u.lookup_id, ''), u.notes, u.last_ipv4, u.last_ipv6, u.last_update_at, u.last_error`

func (db *DB) scanDDNSUpdater(sc interface{ Scan(...any) error }) (models.DDNSUpdater, error) {
	var u models.DDNSUpdater
	var cfg string
	var last int64
	if err := sc.Scan(&u.ID, &u.Name, &u.Enabled, &u.Method, &u.DNSProviderID, &u.Provider, &cfg, &u.Zone, &u.TTL,
		&u.LookupID, &u.Notes, &u.LastIPv4, &u.LastIPv6, &last, &u.LastErr); err != nil {
		return u, err
	}
	u.Config = db.openMap(cfg)
	if last > 0 {
		t := time.Unix(last, 0)
		u.LastUpdate = &t
	}
	return u, nil
}

func (db *DB) ddnsRecords(id string) ([]models.DDNSRecord, error) {
	rows, err := db.conn.Query(`SELECT name, rtype FROM ddns_records WHERE updater_id = ? ORDER BY name, rtype`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DDNSRecord{}
	for rows.Next() {
		var r models.DDNSRecord
		if err := rows.Scan(&r.Name, &r.Type); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListDDNSUpdaters returns every updater with its records, secrets included.
func (db *DB) ListDDNSUpdaters() ([]models.DDNSUpdater, error) {
	rows, err := db.conn.Query(`SELECT ` + ddnsUpdaterCols + ` FROM ddns_updaters u ORDER BY u.sort, u.created_at, u.id`)
	if err != nil {
		return nil, err
	}
	out := []models.DDNSUpdater{}
	for rows.Next() {
		u, err := db.scanDDNSUpdater(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Records, err = db.ddnsRecords(out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetDDNSUpdater returns one updater with its records.
func (db *DB) GetDDNSUpdater(id string) (models.DDNSUpdater, error) {
	u, err := db.scanDDNSUpdater(db.conn.QueryRow(`SELECT `+ddnsUpdaterCols+` FROM ddns_updaters u WHERE u.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return u, errDDNSNotFound
	}
	if err != nil {
		return u, err
	}
	u.Records, err = db.ddnsRecords(id)
	return u, err
}

func nullID[T comparable](v T) any {
	var zero T
	if v == zero {
		return nil
	}
	return v
}

// SaveDDNSUpdater creates (empty ID) or updates an updater and its records.
func (db *DB) SaveDDNSUpdater(u models.DDNSUpdater) (models.DDNSUpdater, error) {
	if u.ID == "" {
		u.ID = newDDNSID("du")
	}
	cfg, err := db.sealJSON(u.Config)
	if err != nil {
		return u, err
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return u, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO ddns_updaters (id, name, enabled, method, dns_provider_id, provider, config, zone, ttl, lookup_id, notes, sort, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(sort), 0) + 1 FROM ddns_updaters), ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, enabled = excluded.enabled, method = excluded.method,
			dns_provider_id = excluded.dns_provider_id, provider = excluded.provider, config = excluded.config, zone = excluded.zone,
			ttl = excluded.ttl, lookup_id = excluded.lookup_id, notes = excluded.notes`,
		u.ID, u.Name, u.Enabled, u.Method, nullID(u.DNSProviderID), u.Provider, cfg, u.Zone, u.TTL, nullID(u.LookupID), u.Notes, time.Now().Unix()); err != nil {
		return u, err
	}
	if _, err := tx.Exec(`DELETE FROM ddns_records WHERE updater_id = ?`, u.ID); err != nil {
		return u, err
	}
	for _, r := range u.Records {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO ddns_records (updater_id, name, rtype) VALUES (?, ?, ?)`, u.ID, r.Name, r.Type); err != nil {
			return u, err
		}
	}
	if err := tx.Commit(); err != nil {
		return u, err
	}
	return db.GetDDNSUpdater(u.ID)
}

// DeleteDDNSUpdater removes an updater and its record list (the records at the DNS host stay).
func (db *DB) DeleteDDNSUpdater(id string) error {
	res, err := db.conn.Exec(`DELETE FROM ddns_updaters WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errDDNSNotFound
	}
	return nil
}

// SetDDNSUpdaterStatus records an update attempt: the addresses now set (on success) and the error.
func (db *DB) SetDDNSUpdaterStatus(id, ipv4, ipv6, errText string, at time.Time) error {
	if errText != "" {
		_, err := db.conn.Exec(`UPDATE ddns_updaters SET last_error = ? WHERE id = ?`, errText, id)
		return err
	}
	_, err := db.conn.Exec(`UPDATE ddns_updaters SET last_ipv4 = ?, last_ipv6 = ?, last_update_at = ?, last_error = '' WHERE id = ?`,
		ipv4, ipv6, at.Unix(), id)
	return err
}

// CurrentDDNSIP returns the last known public IP of a family, or empty when none is known yet.
func (db *DB) CurrentDDNSIP(family int) string {
	var ip string
	_ = db.conn.QueryRow(`SELECT new_ip FROM ddns_ip_history WHERE family = ? ORDER BY ts DESC, id DESC LIMIT 1`, family).Scan(&ip)
	return ip
}

// AddDDNSIPChange records a change of the public IP.
func (db *DB) AddDDNSIPChange(c models.DDNSIPChange) error {
	if c.Time.IsZero() {
		c.Time = time.Now()
	}
	_, err := db.conn.Exec(`INSERT INTO ddns_ip_history (ts, family, old_ip, new_ip, source) VALUES (?, ?, ?, ?, ?)`,
		c.Time.Unix(), c.Family, c.Old, c.New, c.Source)
	return err
}

// DDNSIPHistory returns the newest IP changes first.
func (db *DB) DDNSIPHistory(limit int) ([]models.DDNSIPChange, error) {
	rows, err := db.conn.Query(`SELECT ts, family, old_ip, new_ip, source FROM ddns_ip_history ORDER BY ts DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DDNSIPChange{}
	for rows.Next() {
		var c models.DDNSIPChange
		var ts int64
		if err := rows.Scan(&ts, &c.Family, &c.Old, &c.New, &c.Source); err != nil {
			return nil, err
		}
		c.Time = time.Unix(ts, 0)
		out = append(out, c)
	}
	return out, rows.Err()
}

// PruneDDNSIPHistory deletes IP changes before t, keeping the newest of each family.
func (db *DB) PruneDDNSIPHistory(before time.Time) error {
	_, err := db.conn.Exec(`DELETE FROM ddns_ip_history WHERE ts < ? AND id NOT IN (SELECT MAX(id) FROM ddns_ip_history GROUP BY family)`, before.Unix())
	return err
}

// migrateDDNS (v13) adds Dynamic DNS: settings, IP lookups (seeded with public
// services and the SSH tunnel's server), updaters with their records, and IP history.
func migrateDDNS(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS ddns_settings (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			interval_seconds INTEGER NOT NULL DEFAULT 300,
			drift_hours INTEGER NOT NULL DEFAULT 6,
			cross_check INTEGER NOT NULL DEFAULT 0,
			history_days INTEGER NOT NULL DEFAULT 90
		)`,
		`INSERT OR IGNORE INTO ddns_settings (id) VALUES (1)`,
		`CREATE TABLE IF NOT EXISTS ddns_lookups (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			kind TEXT NOT NULL CHECK (kind IN ('http', 'tunnel')),
			family INTEGER NOT NULL CHECK (family IN (4, 6)),
			url TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL DEFAULT 'GET' CHECK (method IN ('GET', 'POST')),
			headers TEXT NOT NULL DEFAULT '',
			body TEXT NOT NULL DEFAULT '',
			extract TEXT NOT NULL DEFAULT 'auto' CHECK (extract IN ('auto', 'regex', 'json')),
			pattern TEXT NOT NULL DEFAULT '',
			allow_internal INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			timeout_seconds INTEGER NOT NULL DEFAULT 10,
			sort INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS ddns_updaters (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			method TEXT NOT NULL CHECK (method IN ('libdns', 'dyndns2', 'http')),
			dns_provider_id INTEGER REFERENCES dns_providers(id) ON DELETE SET NULL,
			provider TEXT NOT NULL DEFAULT '',
			config TEXT NOT NULL DEFAULT '',
			zone TEXT NOT NULL DEFAULT '',
			ttl INTEGER NOT NULL DEFAULT 300,
			lookup_id TEXT REFERENCES ddns_lookups(id) ON DELETE SET NULL,
			notes TEXT NOT NULL DEFAULT '',
			sort INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL DEFAULT 0,
			last_ipv4 TEXT NOT NULL DEFAULT '',
			last_ipv6 TEXT NOT NULL DEFAULT '',
			last_update_at INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS ddns_records (
			updater_id TEXT NOT NULL REFERENCES ddns_updaters(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			rtype TEXT NOT NULL CHECK (rtype IN ('A', 'AAAA')),
			PRIMARY KEY (updater_id, name, rtype)
		)`,
		`CREATE TABLE IF NOT EXISTS ddns_ip_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			family INTEGER NOT NULL,
			old_ip TEXT NOT NULL DEFAULT '',
			new_ip TEXT NOT NULL,
			source TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ddns_ip_history ON ddns_ip_history(family, ts)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	seed := []struct {
		id, name, kind string
		family         int
		url, extract   string
		pattern        string
		enabled        bool
	}{
		{"lk-tunnel4", "SSH Tunnel End", "tunnel", 4, "https://api.ipify.org", "auto", "", true},
		{"lk-ipify4", "ipify", "http", 4, "https://api.ipify.org", "auto", "", true},
		{"lk-icanhazip4", "icanhazip", "http", 4, "https://ipv4.icanhazip.com", "auto", "", true},
		{"lk-cftrace4", "Cloudflare Trace", "http", 4, "https://1.1.1.1/cdn-cgi/trace", "regex", `ip=(\S+)`, true},
		{"lk-tunnel6", "SSH Tunnel End (IPv6)", "tunnel", 6, "https://api6.ipify.org", "auto", "", false},
		{"lk-ipify6", "ipify (IPv6)", "http", 6, "https://api6.ipify.org", "auto", "", false},
		{"lk-icanhazip6", "icanhazip (IPv6)", "http", 6, "https://ipv6.icanhazip.com", "auto", "", false},
	}
	for i, s := range seed {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO ddns_lookups (id, name, kind, family, url, extract, pattern, enabled, sort)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, s.id, s.name, s.kind, s.family, s.url, s.extract, s.pattern, s.enabled, i+1); err != nil {
			return err
		}
	}
	return nil
}
