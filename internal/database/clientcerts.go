package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Client certificates (schema v19). The CA key is sealed with secret.key; issued
// certificates keep only their public part. A host's requirement and its allowed users,
// groups and certificates are join tables that go with the host (ON DELETE CASCADE).

// v19: client certificate authority, issued certificates and per-host requirements.
func migrateClientCerts(ctx context.Context, tx *sql.Tx) error {
	if err := execAll(ctx, tx,
		`CREATE TABLE IF NOT EXISTS client_cas (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			cert_pem TEXT NOT NULL,
			key_sealed TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
			not_before DATETIME NOT NULL,
			not_after DATETIME NOT NULL,
			active INTEGER NOT NULL DEFAULT 0,
			crl_number INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_client_cas_active ON client_cas(active) WHERE active = 1`,
		`CREATE TABLE IF NOT EXISTS client_certs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ca_id INTEGER NOT NULL REFERENCES client_cas(id) ON DELETE CASCADE,
			serial TEXT NOT NULL UNIQUE,
			common_name TEXT NOT NULL,
			user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
			config_admin INTEGER NOT NULL DEFAULT 0,
			fingerprint TEXT NOT NULL,
			cert_pem TEXT NOT NULL,
			not_before DATETIME NOT NULL,
			not_after DATETIME NOT NULL,
			revoked_at DATETIME,
			revoke_reason TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_client_certs_user ON client_certs(user_id)`,
		// A deleted user's certificates are revoked before the link is cleared.
		`CREATE TRIGGER IF NOT EXISTS trg_client_certs_user_delete BEFORE DELETE ON users BEGIN
			UPDATE client_certs SET revoked_at = CURRENT_TIMESTAMP, revoke_reason = 'user deleted'
			WHERE user_id = OLD.id AND revoked_at IS NULL;
		END`,
		`CREATE TABLE IF NOT EXISTS host_client_auth (
			host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
			mode TEXT NOT NULL CHECK (mode IN ('any', 'picked'))
		)`,
		`CREATE TABLE IF NOT EXISTS host_client_auth_users (
			host_id INTEGER NOT NULL REFERENCES host_client_auth(host_id) ON DELETE CASCADE,
			user_id INTEGER REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_host_client_auth_users ON host_client_auth_users(host_id, IFNULL(user_id, 0))`,
		`CREATE TABLE IF NOT EXISTS host_client_auth_groups (
			host_id INTEGER NOT NULL REFERENCES host_client_auth(host_id) ON DELETE CASCADE,
			group_id INTEGER NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
			PRIMARY KEY (host_id, group_id)
		)`,
		`CREATE TABLE IF NOT EXISTS host_client_auth_certs (
			host_id INTEGER NOT NULL REFERENCES host_client_auth(host_id) ON DELETE CASCADE,
			cert_id INTEGER NOT NULL REFERENCES client_certs(id) ON DELETE CASCADE,
			PRIMARY KEY (host_id, cert_id)
		)`,
	); err != nil {
		return err
	}
	if err := addColumnIfMissing(tx, "global_settings", "client_certs_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	return addColumnIfMissing(tx, "global_settings", "client_cert_days", "INTEGER NOT NULL DEFAULT 365")
}

// cleanClientAuthOrphans drops host requirements and allowed entries whose host, user,
// group or certificate no longer exists (after a snapshot restore).
func cleanClientAuthOrphans(ctx context.Context, x execer) error {
	return execAll(ctx, x,
		`DELETE FROM host_client_auth WHERE host_id NOT IN (SELECT id FROM hosts)`,
		`DELETE FROM host_client_auth_users WHERE host_id NOT IN (SELECT host_id FROM host_client_auth)
			OR (user_id IS NOT NULL AND user_id NOT IN (SELECT id FROM users))`,
		`DELETE FROM host_client_auth_groups WHERE host_id NOT IN (SELECT host_id FROM host_client_auth)
			OR group_id NOT IN (SELECT id FROM user_groups)`,
		`DELETE FROM host_client_auth_certs WHERE host_id NOT IN (SELECT host_id FROM host_client_auth)
			OR cert_id NOT IN (SELECT id FROM client_certs)`,
	)
}

// GetClientCertSettings returns the global client certificate settings.
func (db *DB) GetClientCertSettings() (models.ClientCertSettings, error) {
	var s models.ClientCertSettings
	err := db.conn.QueryRow(`SELECT client_certs_enabled, client_cert_days FROM global_settings WHERE id = 1`).Scan(&s.Enabled, &s.Days)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return s.Normalized(), err
}

// SaveClientCertSettings stores the global client certificate settings.
func (db *DB) SaveClientCertSettings(s models.ClientCertSettings) error {
	s = s.Normalized()
	_, err := db.conn.Exec(`UPDATE global_settings SET client_certs_enabled = ?, client_cert_days = ?, pending_reload = 1 WHERE id = 1`, s.Enabled, s.Days)
	return err
}

// ActiveClientCA returns the active CA and its private key (PEM), or nil when none.
func (db *DB) ActiveClientCA() (*models.ClientCA, string, error) {
	var ca models.ClientCA
	var sealed string
	err := db.conn.QueryRow(`SELECT id, name, cert_pem, key_sealed, fingerprint, not_before, not_after, active, created_at
		FROM client_cas WHERE active = 1`).Scan(&ca.ID, &ca.Name, &ca.CertPEM, &sealed, &ca.Fingerprint, &ca.NotBefore, &ca.NotAfter, &ca.Active, &ca.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	key, err := db.open(sealed)
	if err != nil {
		return nil, "", err
	}
	return &ca, key, nil
}

// CreateClientCA stores a new CA and makes it the active one. Certificates of an older
// CA stay listed but are no longer trusted.
func (db *DB) CreateClientCA(ca *models.ClientCA, keyPEM string) (int64, error) {
	sealed, err := db.seal(keyPEM)
	if err != nil {
		return 0, err
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE client_cas SET active = 0 WHERE active = 1`); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO client_cas (name, cert_pem, key_sealed, fingerprint, not_before, not_after, active) VALUES (?, ?, ?, ?, ?, ?, 1)`,
		ca.Name, ca.CertPEM, sealed, ca.Fingerprint, ca.NotBefore, ca.NotAfter)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE global_settings SET pending_reload = 1 WHERE id = 1`); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// NextCRLNumber raises and returns the revocation list number of a CA.
func (db *DB) NextCRLNumber(caID int64) (int64, error) {
	var n int64
	err := db.conn.QueryRow(`UPDATE client_cas SET crl_number = crl_number + 1 WHERE id = ? RETURNING crl_number`, caID).Scan(&n)
	return n, err
}

const clientCertCols = `c.id, c.ca_id, c.serial, c.common_name, c.user_id, c.config_admin, IFNULL(u.username, ''), c.fingerprint,
	c.cert_pem, c.not_before, c.not_after, c.revoked_at, c.revoke_reason, c.created_by, c.created_at`

func scanClientCert(scan func(...any) error) (models.ClientCert, error) {
	var c models.ClientCert
	var uid sql.NullInt64
	var revoked sql.NullTime
	err := scan(&c.ID, &c.CAID, &c.Serial, &c.CommonName, &uid, &c.ConfigAdmin, &c.Username, &c.Fingerprint,
		&c.CertPEM, &c.NotBefore, &c.NotAfter, &revoked, &c.RevokeReason, &c.CreatedBy, &c.CreatedAt)
	if uid.Valid {
		c.UserID = &uid.Int64
	}
	if revoked.Valid {
		t := revoked.Time
		c.RevokedAt = &t
	}
	return c, err
}

// ListClientCerts returns every issued certificate, newest first, with its status.
func (db *DB) ListClientCerts() ([]models.ClientCert, error) {
	var active int64
	_ = db.conn.QueryRow(`SELECT id FROM client_cas WHERE active = 1`).Scan(&active)
	rows, err := db.conn.Query(`SELECT ` + clientCertCols + ` FROM client_certs c LEFT JOIN users u ON u.id = c.user_id ORDER BY c.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ClientCert{}
	now := time.Now()
	for rows.Next() {
		c, err := scanClientCert(rows.Scan)
		if err != nil {
			return nil, err
		}
		c.Status = models.ClientCertStatus(&c, active, now)
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetClientCert returns one certificate, or nil when it doesn't exist.
func (db *DB) GetClientCert(id int64) (*models.ClientCert, error) {
	list, err := db.ListClientCerts()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, nil
}

// CreateClientCert stores an issued certificate.
func (db *DB) CreateClientCert(c *models.ClientCert) (int64, error) {
	var uid any
	if c.UserID != nil && !c.ConfigAdmin {
		uid = *c.UserID
	}
	res, err := db.conn.Exec(`INSERT INTO client_certs (ca_id, serial, common_name, user_id, config_admin, fingerprint, cert_pem, not_before, not_after, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.CAID, c.Serial, c.CommonName, uid, c.ConfigAdmin, c.Fingerprint, c.CertPEM, c.NotBefore, c.NotAfter, c.CreatedBy)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// RevokeClientCert revokes a certificate; it reports false when it was already revoked.
func (db *DB) RevokeClientCert(id int64, reason string) (bool, error) {
	res, err := db.conn.Exec(`UPDATE client_certs SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL`, time.Now().UTC(), reason, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteClientCert removes a certificate that can no longer be used (expired, or from
// a replaced CA). Revoked certificates stay in the revocation list until they expire.
func (db *DB) DeleteClientCert(id int64) (bool, error) {
	res, err := db.conn.Exec(`DELETE FROM client_certs WHERE id = ? AND (not_after < ? OR ca_id NOT IN (SELECT id FROM client_cas WHERE active = 1))`, id, time.Now().UTC())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		_ = db.MarkClientAuthHostsPending()
	}
	return n > 0, nil
}

// RevokedClientSerials lists the revoked, unexpired certificates of a CA (its CRL).
func (db *DB) RevokedClientSerials(caID int64) ([]string, []time.Time, error) {
	rows, err := db.conn.Query(`SELECT serial, revoked_at FROM client_certs WHERE ca_id = ? AND revoked_at IS NOT NULL AND not_after > ? ORDER BY id`, caID, time.Now().UTC())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var serials []string
	var times []time.Time
	for rows.Next() {
		var s string
		var t time.Time
		if err := rows.Scan(&s, &t); err != nil {
			return nil, nil, err
		}
		serials, times = append(serials, s), append(times, t)
	}
	return serials, times, rows.Err()
}

// MarkClientAuthHostsPending marks the hosts that require client certificates as
// changed (their allowed users, groups or certificates changed).
func (db *DB) MarkClientAuthHostsPending() error {
	res, err := db.conn.Exec(`UPDATE hosts SET pending = 1 WHERE id IN (SELECT host_id FROM host_client_auth WHERE mode = 'picked')`)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return db.SetPendingReload(true)
	}
	return nil
}

// ListHostClientAuth returns the client certificate requirement of every host that has one.
func (db *DB) ListHostClientAuth() (map[int64]*models.HostClientAuth, error) {
	out := map[int64]*models.HostClientAuth{}
	rows, err := db.conn.Query(`SELECT host_id, mode FROM host_client_auth`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		a := &models.HostClientAuth{Users: []int64{}, Groups: []int64{}, Certs: []int64{}}
		if err := rows.Scan(&id, &a.Mode); err != nil {
			rows.Close()
			return nil, err
		}
		out[id] = a
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, q := range []struct {
		sql string
		add func(a *models.HostClientAuth, v int64)
	}{
		{`SELECT host_id, IFNULL(user_id, 0) FROM host_client_auth_users`, func(a *models.HostClientAuth, v int64) { a.Users = append(a.Users, v) }},
		{`SELECT host_id, group_id FROM host_client_auth_groups`, func(a *models.HostClientAuth, v int64) { a.Groups = append(a.Groups, v) }},
		{`SELECT host_id, cert_id FROM host_client_auth_certs`, func(a *models.HostClientAuth, v int64) { a.Certs = append(a.Certs, v) }},
	} {
		rows, err := db.conn.Query(q.sql)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, v int64
			if err := rows.Scan(&id, &v); err != nil {
				rows.Close()
				return nil, err
			}
			if a := out[id]; a != nil {
				q.add(a, v)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	for _, a := range out {
		for _, l := range [][]int64{a.Users, a.Groups, a.Certs} {
			sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
		}
	}
	return out, nil
}

// fillClientAuth loads the hosts' client certificate requirements (best effort: before
// the v19 migration the tables don't exist yet).
func (db *DB) fillClientAuth(hosts []models.Host) {
	all, err := db.ListHostClientAuth()
	if err != nil {
		return
	}
	for i := range hosts {
		a := all[hosts[i].ID]
		if a == nil {
			a = &models.HostClientAuth{Users: []int64{}, Groups: []int64{}, Certs: []int64{}}
		}
		hosts[i].ClientAuth = a
	}
}

// SaveHostClientAuth replaces a host's client certificate requirement (mode "" removes it).
func (db *DB) SaveHostClientAuth(hostID int64, a *models.HostClientAuth) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM host_client_auth WHERE host_id = ?`, hostID); err != nil {
		return err
	}
	if a != nil && (a.Mode == models.ClientAuthAny || a.Mode == models.ClientAuthPicked) {
		if _, err := tx.Exec(`INSERT INTO host_client_auth (host_id, mode) VALUES (?, ?)`, hostID, a.Mode); err != nil {
			return err
		}
		if a.Mode == models.ClientAuthPicked {
			for _, u := range a.Users {
				var uid any
				if u > 0 {
					uid = u
				}
				if _, err := tx.Exec(`INSERT OR IGNORE INTO host_client_auth_users (host_id, user_id) VALUES (?, ?)`, hostID, uid); err != nil {
					return clientAuthLinkError(err)
				}
			}
			for _, g := range a.Groups {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO host_client_auth_groups (host_id, group_id) VALUES (?, ?)`, hostID, g); err != nil {
					return clientAuthLinkError(err)
				}
			}
			for _, c := range a.Certs {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO host_client_auth_certs (host_id, cert_id) VALUES (?, ?)`, hostID, c); err != nil {
					return clientAuthLinkError(err)
				}
			}
		}
	}
	return tx.Commit()
}

func clientAuthLinkError(err error) error {
	return fmt.Errorf("a picked user, group or client certificate no longer exists: %w", err)
}
