package database

import (
	"database/sql"
	"errors"
	"strings"
)

// UserTOTP is a user's two-factor (authenticator app) setup. The username keys it, so
// it also works for the superuser from config.yaml.
type UserTOTP struct {
	Username string
	Secret   string   // base32
	Enabled  bool     // false while setup is not confirmed yet
	Recovery []string // bcrypt hashes of unused recovery codes
	LastStep int64    // last accepted time step (a code can't be used twice)
}

// GetUserTOTP returns the user's setup, or nil when there is none.
func (db *DB) GetUserTOTP(username string) (*UserTOTP, error) {
	var t UserTOTP
	var rec string
	err := db.conn.QueryRow(`SELECT username, secret, enabled, recovery, last_step FROM user_totp WHERE username = ?`,
		strings.ToLower(username)).Scan(&t.Username, &t.Secret, &t.Enabled, &rec, &t.LastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if rec != "" {
		t.Recovery = strings.Split(rec, "\n")
	}
	return &t, nil
}

// SaveUserTOTP stores (inserts or replaces) the setup.
func (db *DB) SaveUserTOTP(t *UserTOTP) error {
	_, err := db.conn.Exec(`INSERT INTO user_totp (username, secret, enabled, recovery, last_step, updated_at)
		VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(username) DO UPDATE SET secret=excluded.secret, enabled=excluded.enabled,
			recovery=excluded.recovery, last_step=excluded.last_step, updated_at=CURRENT_TIMESTAMP`,
		strings.ToLower(t.Username), t.Secret, t.Enabled, strings.Join(t.Recovery, "\n"), t.LastStep)
	return err
}

// DeleteUserTOTP removes two-factor sign-in for the user.
func (db *DB) DeleteUserTOTP(username string) error {
	_, err := db.conn.Exec(`DELETE FROM user_totp WHERE username = ?`, strings.ToLower(username))
	return err
}

// TOTPUsers returns the usernames with two-factor sign-in turned on.
func (db *DB) TOTPUsers() map[string]bool {
	out := map[string]bool{}
	rows, err := db.conn.Query(`SELECT username FROM user_totp WHERE enabled = 1`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil {
			out[u] = true
		}
	}
	return out
}

// RenameUserTOTP moves a two-factor setup to the user's new name.
func (db *DB) RenameUserTOTP(from, to string) error {
	from, to = strings.ToLower(from), strings.ToLower(to)
	if from == to {
		return nil
	}
	if _, err := db.conn.Exec(`DELETE FROM user_totp WHERE username = ?`, to); err != nil {
		return err
	}
	_, err := db.conn.Exec(`UPDATE user_totp SET username = ? WHERE username = ?`, to, from)
	return err
}
