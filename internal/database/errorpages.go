package database

import (
	"context"
	"database/sql"

	"github.com/Cerothen/CMDdy/internal/models"
)

// errorPagesTable holds one row per customised error page (unknown hosts, 401, 403,
// 404, 429, 500, 502, 503, 504). It is part of the configuration (ConfigTables), so snapshots keep it.
const errorPagesTable = `CREATE TABLE IF NOT EXISTS error_pages (
	code TEXT PRIMARY KEY CHECK (code IN ('unknown', '401', '403', '404', '429', '500', '502', '503', '504')),
	mode TEXT NOT NULL DEFAULT 'default' CHECK (mode IN ('default', 'page', 'html', 'redirect')),
	title TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL DEFAULT '',
	html TEXT NOT NULL DEFAULT '',
	redirect_url TEXT NOT NULL DEFAULT ''
)`

// migrateErrorPages adds the error_pages table to databases made before it existed.
func migrateErrorPages(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, errorPagesTable)
	return err
}

// migrateErrorPages5xx rebuilds error_pages so it accepts the 5xx codes.
func migrateErrorPages5xx(ctx context.Context, tx *sql.Tx) error {
	for _, s := range []string{
		`ALTER TABLE error_pages RENAME TO error_pages_old`,
		errorPagesTable,
		`INSERT INTO error_pages (code, mode, title, message, html, redirect_url) SELECT code, mode, title, message, html, redirect_url FROM error_pages_old`,
		`DROP TABLE error_pages_old`,
	} {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// migrateErrorPagesOnDisk (v11) adds each page's file path and the single-row
// error_page_settings table that says where Custom HTML pages are kept.
func migrateErrorPagesOnDisk(ctx context.Context, tx *sql.Tx) error {
	if err := addColumnIfMissing(tx, "error_pages", "path", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	for _, s := range []string{
		`CREATE TABLE IF NOT EXISTS error_page_settings (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			storage TEXT NOT NULL DEFAULT 'caddyfile' CHECK (storage IN ('caddyfile', 'disk'))
		)`,
		`INSERT OR IGNORE INTO error_page_settings (id, storage) VALUES (1, 'caddyfile')`,
	} {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// GetErrorPageStorage returns where Custom HTML pages are kept (models.ErrorPageStorage*).
func (db *DB) GetErrorPageStorage() string {
	var s string
	if err := db.conn.QueryRow(`SELECT storage FROM error_page_settings WHERE id = 1`).Scan(&s); err != nil || s == "" {
		return models.ErrorPageStorageCaddyfile
	}
	return s
}

// GetErrorPages returns the stored pages by code (codes never saved are missing).
func (db *DB) GetErrorPages() (map[string]models.ErrorPage, error) {
	rows, err := db.conn.Query(`SELECT code, mode, title, message, html, redirect_url, path FROM error_pages`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]models.ErrorPage{}
	for rows.Next() {
		var p models.ErrorPage
		if err := rows.Scan(&p.Code, &p.Mode, &p.Title, &p.Message, &p.HTML, &p.RedirectURL, &p.Path); err != nil {
			return nil, err
		}
		out[p.Code] = p
	}
	return out, rows.Err()
}

// SaveErrorPages stores the pages and marks every host pending (they change each site's
// error handling).
func (db *DB) SaveErrorPages(pages []models.ErrorPage) error {
	return db.SaveErrorPagesStorage("", pages)
}

// SaveErrorPagesStorage stores the pages and, unless storage is "", where Custom HTML
// pages are kept; every host is marked pending.
func (db *DB) SaveErrorPagesStorage(storage string, pages []models.ErrorPage) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if storage != "" {
		if _, err := tx.Exec(`INSERT INTO error_page_settings (id, storage) VALUES (1, ?)
			ON CONFLICT(id) DO UPDATE SET storage=excluded.storage`, storage); err != nil {
			return err
		}
	}
	for _, p := range pages {
		if p.Mode == "" {
			p.Mode = "default"
		}
		if _, err := tx.Exec(`INSERT INTO error_pages (code, mode, title, message, html, redirect_url, path) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(code) DO UPDATE SET mode=excluded.mode, title=excluded.title, message=excluded.message, html=excluded.html, redirect_url=excluded.redirect_url, path=excluded.path`,
			p.Code, p.Mode, p.Title, p.Message, p.HTML, p.RedirectURL, p.Path); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE hosts SET pending = 1`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE global_settings SET pending_reload = 1 WHERE id = 1`); err != nil {
		return err
	}
	return tx.Commit()
}
