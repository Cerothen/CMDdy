package database

import "github.com/Cerothen/CMDdy/internal/models"

// ListWAFExclusions returns every firewall rule exclusion, oldest first.
func (db *DB) ListWAFExclusions() ([]models.WAFExclusion, error) {
	rows, err := db.conn.Query(`SELECT id, host_id, rule_id, path, variable, note, created_by, COALESCE(created_at, '')
		FROM waf_exclusions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.WAFExclusion{}
	for rows.Next() {
		var e models.WAFExclusion
		if err := rows.Scan(&e.ID, &e.HostID, &e.RuleID, &e.Path, &e.Variable, &e.Note, &e.CreatedBy, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CreateWAFExclusion stores a new exclusion and sets its ID.
func (db *DB) CreateWAFExclusion(e *models.WAFExclusion) error {
	res, err := db.conn.Exec(`INSERT INTO waf_exclusions (host_id, rule_id, path, variable, note, created_by) VALUES (?, ?, ?, ?, ?, ?)`,
		e.HostID, e.RuleID, e.Path, e.Variable, e.Note, e.CreatedBy)
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	return db.SetPendingReload(true)
}

// DeleteWAFExclusion removes one exclusion.
func (db *DB) DeleteWAFExclusion(id int64) error {
	if _, err := db.conn.Exec(`DELETE FROM waf_exclusions WHERE id = ?`, id); err != nil {
		return err
	}
	return db.SetPendingReload(true)
}

// DeleteWAFExclusionsForHost removes the exclusions of a deleted host.
func (db *DB) DeleteWAFExclusionsForHost(hostID int64) error {
	_, err := db.conn.Exec(`DELETE FROM waf_exclusions WHERE host_id = ?`, hostID)
	return err
}
