package database

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// ConfigTables are the tables that make up the proxy configuration. Users, sessions,
// bans, statistics, health events and the audit log are not part of a config snapshot.
var ConfigTables = []string{"hosts", "routes", "custom_blocks", "forward_auth_providers", "basic_auth_groups",
	"basic_auth_users", "tls_config", "global_settings", "caddy_plugins", "wildcard_certs", "access_lists", "waf_exclusions", "error_pages", "error_page_settings", "tls_resolvers",
	"host_client_auth", "host_client_auth_users", "host_client_auth_groups", "host_client_auth_certs", "tunnel_forwards"}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func sqlString(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// SnapshotConfig writes the configuration tables into a new SQLite file at path.
func (db *DB) SnapshotConfig(path string) error {
	_ = os.Remove(path)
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
	// Tables are copied one by one, so a host can be copied before the access list it
	// links to: check foreign keys only once the copy is complete.
	if _, err := c.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() { _, _ = c.ExecContext(ctx, `PRAGMA foreign_keys = ON`) }()
	for _, t := range ConfigTables {
		var ddl string
		if err := c.QueryRowContext(ctx, `SELECT sql FROM main.sqlite_master WHERE type='table' AND name=?`, t).Scan(&ddl); err != nil {
			continue
		}
		// Recreate the table with its real definition (types, defaults) in the snapshot.
		idx := strings.Index(ddl, "(")
		if idx < 0 {
			continue
		}
		create := "CREATE TABLE snap." + quoteIdent(t) + " " + ddl[idx:]
		if _, err := c.ExecContext(ctx, create); err != nil {
			// Fall back to a plain copy if the definition can't be reused.
			if _, err2 := c.ExecContext(ctx, `CREATE TABLE snap.`+quoteIdent(t)+` AS SELECT * FROM main.`+quoteIdent(t)); err2 != nil {
				return fmt.Errorf("snapshot %s: %w", t, err2)
			}
			continue
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO snap.`+quoteIdent(t)+` SELECT * FROM main.`+quoteIdent(t)); err != nil {
			return fmt.Errorf("snapshot %s: %w", t, err)
		}
	}
	return nil
}

// RestoreConfig replaces the configuration tables with those in the snapshot at path.
// Columns are matched by name, so snapshots from older versions restore too. Every host
// is marked pending afterwards; nothing reaches Caddy until the config is applied.
func (db *DB) RestoreConfig(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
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

	colsOf := func(schema, t string) (map[string]bool, []string, error) {
		rows, err := c.QueryContext(ctx, `PRAGMA `+schema+`.table_info(`+quoteIdent(t)+`)`)
		if err != nil {
			return nil, nil, err
		}
		defer rows.Close()
		set := map[string]bool{}
		var order []string
		for rows.Next() {
			var cid, notnull, pk int
			var name, typ string
			var dflt interface{}
			if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
				return nil, nil, err
			}
			set[name] = true
			order = append(order, name)
		}
		return set, order, rows.Err()
	}

	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range ConfigTables {
		snapCols, _, err := colsOf("snap", t)
		if err != nil {
			return err
		}
		if len(snapCols) == 0 {
			continue // table not in this snapshot
		}
		_, mainOrder, err := colsOf("main", t)
		if err != nil {
			return err
		}
		var common []string
		for _, col := range mainOrder {
			if snapCols[col] {
				common = append(common, quoteIdent(col))
			}
		}
		if len(common) == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM main.`+quoteIdent(t)); err != nil {
			return fmt.Errorf("restore %s: %w", t, err)
		}
		list := strings.Join(common, ", ")
		if _, err := tx.ExecContext(ctx, `INSERT INTO main.`+quoteIdent(t)+` (`+list+`) SELECT `+list+` FROM snap.`+quoteIdent(t)); err != nil {
			return fmt.Errorf("restore %s: %w", t, err)
		}
	}
	// A snapshot is self-consistent, but drop links that still point nowhere.
	if err := cleanOrphans(ctx, tx); err != nil {
		return err
	}
	if err := cleanClientAuthOrphans(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET pending = 1`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE global_settings SET pending_reload = 1 WHERE id = 1`); err != nil {
		return err
	}
	return tx.Commit()
}

// BackupTo writes a consistent copy of the whole database to path.
func (db *DB) BackupTo(path string) error {
	_ = os.Remove(path)
	_, err := db.conn.Exec(`VACUUM INTO ` + sqlString(path))
	return err
}
