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
	// StateOnDemandAskPort is the loopback port of the on-demand TLS ask endpoint.
	StateOnDemandAskPort = "ondemand_ask_port"
	// StateOPNsensePorts is "<http>/<https>" while OPNsense sets Caddy's main ports ("" = it doesn't).
	StateOPNsensePorts = "opnsense_ports"
	// StateOPNsenseTunnelPorts is the same for the ports the tunnel forwards lead to.
	StateOPNsenseTunnelPorts = "opnsense_tunnel_ports"
	// StateOPNsenseLocalDNS is what the CMDdy page in OPNsense last set up for Local DNS (JSON).
	StateOPNsenseLocalDNS = "opnsense_localdns"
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

// StateAppliedCaddyfile holds the Caddyfile Caddy runs, encrypted with the secrets key.
// It lives only here (and in Caddy's memory): CMDdy loads it through the admin API.
const StateAppliedCaddyfile = "applied_caddyfile"

// AppliedCaddyfile returns the last applied Caddyfile; ok is false when none was applied yet.
func (db *DB) AppliedCaddyfile() (content string, ok bool, err error) {
	v, set, err := db.GetState(StateAppliedCaddyfile)
	if err != nil || !set || v == "" {
		return "", false, err
	}
	s, err := db.open(v)
	if err != nil {
		return "", false, err
	}
	return s, true, nil
}

// SetAppliedCaddyfile stores the Caddyfile Caddy runs.
func (db *DB) SetAppliedCaddyfile(content string) error {
	v, err := db.seal(content)
	if err != nil {
		return err
	}
	return db.SetState(StateAppliedCaddyfile, v)
}

// SealText encrypts text with the secrets key (for files that would otherwise hold
// secrets in plain text, such as snapshot Caddyfiles).
func (db *DB) SealText(s string) (string, error) { return db.seal(s) }

// OpenText decrypts text sealed by SealText; plain text passes through unchanged.
func (db *DB) OpenText(s string) (string, error) { return db.open(s) }
