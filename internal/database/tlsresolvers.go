package database

import (
	"context"
	"database/sql"
)

// v15: the DNS resolvers Caddy uses for TLS lookups (ACME DNS-01 propagation checks),
// one row per address in the order given. No rows = the operating system's resolvers.
func migrateTLSResolvers(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS tls_resolvers (
		position INTEGER PRIMARY KEY,
		address TEXT NOT NULL UNIQUE
	)`)
	return err
}

func (db *DB) tlsResolvers() ([]string, error) {
	rows, err := db.conn.Query(`SELECT address FROM tls_resolvers ORDER BY position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func saveTLSResolvers(tx *sql.Tx, addrs []string) error {
	if _, err := tx.Exec(`DELETE FROM tls_resolvers`); err != nil {
		return err
	}
	for i, a := range addrs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO tls_resolvers (position, address) VALUES (?, ?)`, i, a); err != nil {
			return err
		}
	}
	return nil
}
