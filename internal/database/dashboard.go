package database

import (
	"context"
	"database/sql"
)

// Dashboard configuration per user: the widget layout, each widget's own settings and the
// auto-refresh interval. user_id is NULL for the config.yaml admin, who has no users row.
func migrateDashboards(ctx context.Context, tx *sql.Tx) error {
	for _, s := range []string{
		`CREATE TABLE IF NOT EXISTS dashboards (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
			refresh_ms INTEGER
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboards_user ON dashboards(IFNULL(user_id, 0))`,
		`CREATE TABLE IF NOT EXISTS dashboard_widgets (
			dashboard_id INTEGER NOT NULL REFERENCES dashboards(id) ON DELETE CASCADE,
			widget TEXT NOT NULL,
			position INTEGER NOT NULL,
			x INTEGER,
			y INTEGER,
			w INTEGER NOT NULL,
			h INTEGER,
			auto INTEGER NOT NULL DEFAULT 1,
			hidden INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (dashboard_id, widget)
		)`,
		`CREATE TABLE IF NOT EXISTS dashboard_widget_settings (
			dashboard_id INTEGER NOT NULL REFERENCES dashboards(id) ON DELETE CASCADE,
			widget TEXT NOT NULL,
			key TEXT NOT NULL,
			value TEXT NOT NULL,
			PRIMARY KEY (dashboard_id, widget, key)
		)`,
	} {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// DashboardWidget is one widget's place on a user's dashboard grid (12 columns).
type DashboardWidget struct {
	ID     string `json:"id"`
	X      *int   `json:"x,omitempty"`
	Y      *int   `json:"y,omitempty"`
	W      int    `json:"w"`
	H      *int   `json:"h,omitempty"`
	Auto   bool   `json:"auto"`
	Hidden bool   `json:"hidden"`
}

// Dashboard is a user's dashboard configuration. A nil field was never saved (or, in a
// save, is left as it is).
type Dashboard struct {
	RefreshMs *int                         `json:"refresh_ms"`
	Widgets   []DashboardWidget            `json:"widgets"`
	Settings  map[string]map[string]string `json:"settings"`
}

func userKey(userID int64) interface{} {
	if userID == 0 {
		return nil
	}
	return userID
}

// GetDashboard returns the user's dashboard configuration (empty when never saved).
func (db *DB) GetDashboard(userID int64) (*Dashboard, error) {
	d := &Dashboard{Widgets: []DashboardWidget{}, Settings: map[string]map[string]string{}}
	var id int64
	var refresh sql.NullInt64
	err := db.conn.QueryRow(`SELECT id, refresh_ms FROM dashboards WHERE user_id IS ?`, userKey(userID)).Scan(&id, &refresh)
	if err == sql.ErrNoRows {
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	if refresh.Valid {
		v := int(refresh.Int64)
		d.RefreshMs = &v
	}
	rows, err := db.conn.Query(`SELECT widget, x, y, w, h, auto, hidden FROM dashboard_widgets WHERE dashboard_id = ? ORDER BY position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var wd DashboardWidget
		var x, y, h sql.NullInt64
		if err := rows.Scan(&wd.ID, &x, &y, &wd.W, &h, &wd.Auto, &wd.Hidden); err != nil {
			return nil, err
		}
		wd.X, wd.Y, wd.H = nullInt(x), nullInt(y), nullInt(h)
		d.Widgets = append(d.Widgets, wd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	srows, err := db.conn.Query(`SELECT widget, key, value FROM dashboard_widget_settings WHERE dashboard_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer srows.Close()
	for srows.Next() {
		var w, k, v string
		if err := srows.Scan(&w, &k, &v); err != nil {
			return nil, err
		}
		if d.Settings[w] == nil {
			d.Settings[w] = map[string]string{}
		}
		d.Settings[w][k] = v
	}
	return d, srows.Err()
}

func nullInt(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int64)
	return &n
}

// SaveDashboard stores the non-nil parts of d for the user: the refresh interval, the
// whole widget layout, and the settings of each widget named in d.Settings.
func (db *DB) SaveDashboard(userID int64, d *Dashboard) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRow(`SELECT id FROM dashboards WHERE user_id IS ?`, userKey(userID)).Scan(&id)
	if err == sql.ErrNoRows {
		res, err := tx.Exec(`INSERT INTO dashboards (user_id) VALUES (?)`, userKey(userID))
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if d.RefreshMs != nil {
		if _, err := tx.Exec(`UPDATE dashboards SET refresh_ms = ? WHERE id = ?`, *d.RefreshMs, id); err != nil {
			return err
		}
	}
	if d.Widgets != nil {
		if _, err := tx.Exec(`DELETE FROM dashboard_widgets WHERE dashboard_id = ?`, id); err != nil {
			return err
		}
		for i, wd := range d.Widgets {
			if _, err := tx.Exec(`INSERT INTO dashboard_widgets (dashboard_id, widget, position, x, y, w, h, auto, hidden) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				id, wd.ID, i, wd.X, wd.Y, wd.W, wd.H, wd.Auto, wd.Hidden); err != nil {
				return err
			}
		}
	}
	for w, kv := range d.Settings {
		if _, err := tx.Exec(`DELETE FROM dashboard_widget_settings WHERE dashboard_id = ? AND widget = ?`, id, w); err != nil {
			return err
		}
		for k, v := range kv {
			if _, err := tx.Exec(`INSERT INTO dashboard_widget_settings (dashboard_id, widget, key, value) VALUES (?, ?, ?, ?)`, id, w, k, v); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// ResetDashboard forgets the user's dashboard configuration.
func (db *DB) ResetDashboard(userID int64) error {
	_, err := db.conn.Exec(`DELETE FROM dashboards WHERE user_id IS ?`, userKey(userID))
	return err
}
