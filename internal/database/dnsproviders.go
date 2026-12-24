package database

import (
	"context"
	"database/sql"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// DNS-01 challenge providers: several can be configured. tls_config.dns_provider_id names
// the default one (Caddy's global acme_dns); its type and credentials are copied into
// tls_config.dns_provider / dns_credentials so everything reading the TLS config keeps
// working. There may be no default; each wildcard certificate names the provider it uses.

// migrateDNSProviders moves a provider set before multi-provider support into the list.
func migrateDNSProviders(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM dns_providers`).Scan(&n); err != nil || n > 0 {
		return err
	}
	var provider, creds string
	var id int64
	if err := tx.QueryRow(`SELECT dns_provider, dns_credentials, dns_provider_id FROM tls_config WHERE id = 1`).Scan(&provider, &creds, &id); err != nil {
		return nil // no TLS row yet
	}
	if strings.TrimSpace(provider) == "" || id != 0 {
		return nil
	}
	name := provider
	if p, ok := models.DNSProviderByID(provider); ok {
		name = p.Name
	}
	res, err := tx.Exec(`INSERT INTO dns_providers (name, provider, credentials) VALUES (?, ?, ?)`, name, provider, creds)
	if err != nil {
		return err
	}
	newID, _ := res.LastInsertId()
	_, err = tx.Exec(`UPDATE tls_config SET dns_provider_id = ? WHERE id = 1`, newID)
	return err
}

// ListDNSProviderConfigs returns the configured DNS-01 providers with their credentials.
func (db *DB) ListDNSProviderConfigs() ([]models.DNSProviderConfig, error) {
	rows, err := db.conn.Query(`SELECT id, name, provider, credentials, created_at FROM dns_providers ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DNSProviderConfig{}
	for rows.Next() {
		var p models.DNSProviderConfig
		if err := rows.Scan(&p.ID, &p.Name, &p.Provider, &p.Credentials, &p.CreatedAt); err != nil {
			return nil, err
		}
		if p.Credentials, err = db.open(p.Credentials); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetDNSProviderConfig returns one provider, or nil when it doesn't exist.
func (db *DB) GetDNSProviderConfig(id int64) (*models.DNSProviderConfig, error) {
	list, err := db.ListDNSProviderConfigs()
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

func (db *DB) CreateDNSProviderConfig(p *models.DNSProviderConfig) (int64, error) {
	creds, err := db.seal(p.Credentials)
	if err != nil {
		return 0, err
	}
	res, err := db.conn.Exec(`INSERT INTO dns_providers (name, provider, credentials) VALUES (?, ?, ?)`, p.Name, p.Provider, creds)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	// Wildcards added before any provider use the first one.
	only, err := db.wildcardProvider()
	if err != nil {
		return 0, err
	}
	if only == id {
		if _, err := db.conn.Exec(`UPDATE wildcard_certs SET dns_provider_id = ? WHERE dns_provider_id = 0`, id); err != nil {
			return 0, err
		}
		db.markWildcardChange()
	}
	return id, nil
}

// UpdateDNSProviderConfig saves a provider and refreshes the default copy in tls_config.
func (db *DB) UpdateDNSProviderConfig(p *models.DNSProviderConfig) error {
	creds, err := db.seal(p.Credentials)
	if err != nil {
		return err
	}
	if _, err := db.conn.Exec(`UPDATE dns_providers SET name = ?, provider = ?, credentials = ? WHERE id = ?`, p.Name, p.Provider, creds, p.ID); err != nil {
		return err
	}
	db.markWildcardChange()
	return db.syncDefaultDNS()
}

// DeleteDNSProviderConfig removes a provider. Wildcards that used it go back to the
// default; when it was the default, no default is left.
func (db *DB) DeleteDNSProviderConfig(id int64) error {
	if _, err := db.conn.Exec(`DELETE FROM dns_providers WHERE id = ?`, id); err != nil {
		return err
	}
	_, _ = db.conn.Exec(`UPDATE wildcard_certs SET dns_provider_id = 0 WHERE dns_provider_id = ?`, id)
	_, _ = db.conn.Exec(`UPDATE tls_config SET dns_provider_id = 0 WHERE dns_provider_id = ?`, id)
	db.markWildcardChange()
	return db.syncDefaultDNS()
}

// pinWildcardsToDefault gives wildcards without a provider of their own the current default
// one, so that changing or clearing the default doesn't stop them.
func pinWildcardsToDefault(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE wildcard_certs SET dns_provider_id = COALESCE((SELECT dns_provider_id FROM tls_config WHERE id = 1), 0)
		WHERE dns_provider_id = 0`)
	return err
}

// wildcardProvider returns the provider to store for a wildcard saved without one: the
// default, else the only configured provider, else 0 (none).
func (db *DB) wildcardProvider() (id int64, err error) {
	err = db.conn.QueryRow(`SELECT COALESCE(
		(SELECT dns_provider_id FROM tls_config WHERE id = 1 AND (dns_provider_id > 0 OR dns_provider <> '')),
		(SELECT MIN(id) FROM dns_providers WHERE (SELECT COUNT(*) FROM dns_providers) = 1), 0)`).Scan(&id)
	return id, err
}

// syncDefaultDNS copies the default provider's type and credentials into tls_config.
func (db *DB) syncDefaultDNS() error {
	var id int64
	if err := db.conn.QueryRow(`SELECT dns_provider_id FROM tls_config WHERE id = 1`).Scan(&id); err != nil {
		return err
	}
	provider, creds := "", ""
	if id > 0 {
		p, err := db.GetDNSProviderConfig(id)
		if err != nil {
			return err
		}
		if p != nil {
			provider = p.Provider
			if creds, err = db.seal(p.Credentials); err != nil {
				return err
			}
		}
	}
	_, err := db.conn.Exec(`UPDATE tls_config SET dns_provider = ?, dns_credentials = ? WHERE id = 1`, provider, creds)
	if err == nil {
		_ = db.SetPendingReload(true)
	}
	return err
}
