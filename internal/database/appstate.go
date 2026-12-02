package database

import (
	"database/sql"
	"errors"
	"strconv"
)

// App state keys.
const (
	StateInstalled    = "installed"     // "true" once the first-run setup wizard is completed
	StateSnapshotKeep = "snapshot_keep" // how many unpinned config snapshots are kept
)

// GetState returns the value stored under key and whether it is set.
func (db *DB) GetState(key string) (string, bool, error) {
	var v string
	err := db.conn.QueryRow(`SELECT value FROM app_state WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// SetState stores value under key.
func (db *DB) SetState(key, value string) error {
	_, err := db.conn.Exec(`INSERT INTO app_state (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// Installed reports whether first-run setup is complete; set is false when it was
// never recorded (a new database, or one from before the flag existed).
func (db *DB) Installed() (installed, set bool, err error) {
	v, set, err := db.GetState(StateInstalled)
	return v == "true", set, err
}

// SetInstalled records whether first-run setup is complete.
func (db *DB) SetInstalled(v bool) error { return db.SetState(StateInstalled, strconv.FormatBool(v)) }

// DefaultSnapshotKeep is how many unpinned config snapshots are kept by default.
const DefaultSnapshotKeep = 50

// SnapshotKeep returns how many unpinned config snapshots are kept.
func (db *DB) SnapshotKeep() int {
	if v, ok, _ := db.GetState(StateSnapshotKeep); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return DefaultSnapshotKeep
}

// SetSnapshotKeep sets how many unpinned config snapshots are kept.
func (db *DB) SetSnapshotKeep(n int) error { return db.SetState(StateSnapshotKeep, strconv.Itoa(n)) }
