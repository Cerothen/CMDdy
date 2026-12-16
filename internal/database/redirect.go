package database

import (
	"context"
	"database/sql"
)

// v23: hosts and routes of type "redirect" answer with a redirect to redirect_to using
// redirect_code (301, 302, 303, 307 or 308).
func migrateRedirects(_ context.Context, tx *sql.Tx) error {
	return addRedirectColumns(tx)
}

func addRedirectColumns(tx *sql.Tx) error {
	for _, t := range []string{"hosts", "routes"} {
		if err := addColumnIfMissing(tx, t, "redirect_to", "TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		if err := addColumnIfMissing(tx, t, "redirect_code", "INTEGER NOT NULL DEFAULT 302"); err != nil {
			return err
		}
	}
	return nil
}
