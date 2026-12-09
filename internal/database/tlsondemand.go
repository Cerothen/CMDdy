package database

import (
	"context"
	"database/sql"
)

// v10: global TLS versions and on-demand TLS (tls_config), and each host's on-demand
// choice. A host's empty tls_protocols now inherits the global versions, whose default
// ("") is Caddy's own, so existing hosts keep the same TLS versions.
func migrateTLSOnDemand(_ context.Context, tx *sql.Tx) error { return addTLSOnDemandColumns(tx) }

func addTLSOnDemandColumns(tx *sql.Tx) error {
	for _, c := range []struct{ table, col, def string }{
		{"tls_config", "tls_protocols", "TEXT NOT NULL DEFAULT ''"},
		{"tls_config", "on_demand", "INTEGER NOT NULL DEFAULT 0"},
		{"tls_config", "on_demand_interval", "INTEGER NOT NULL DEFAULT 0"},
		{"tls_config", "on_demand_burst", "INTEGER NOT NULL DEFAULT 0"},
		{"hosts", "tls_on_demand", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := addColumnIfMissing(tx, c.table, c.col, c.def); err != nil {
			return err
		}
	}
	return nil
}
