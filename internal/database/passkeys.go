package database

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"time"
)

// Passkey is a WebAuthn credential of a user (the credential JSON is opaque here).
type Passkey struct {
	ID         int64      `json:"id"`
	Username   string     `json:"username"`
	Name       string     `json:"name"`
	RPID       string     `json:"rp_id"`
	CredID     []byte     `json:"-"`
	Credential string     `json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// PasskeyHandle returns the user's random WebAuthn user handle, creating it once.
func (db *DB) PasskeyHandle(username string) ([]byte, error) {
	var h []byte
	err := db.conn.QueryRow(`SELECT handle FROM passkey_users WHERE username = ?`, username).Scan(&h)
	if err == nil {
		return h, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	h = make([]byte, 32)
	if _, err := rand.Read(h); err != nil {
		return nil, err
	}
	if _, err := db.conn.Exec(`INSERT INTO passkey_users (username, handle) VALUES (?, ?)`, username, h); err != nil {
		return nil, err
	}
	return h, nil
}

// PasskeyUser finds the username of a user handle.
func (db *DB) PasskeyUser(handle []byte) (string, error) {
	var u string
	err := db.conn.QueryRow(`SELECT username FROM passkey_users WHERE handle = ?`, handle).Scan(&u)
	return u, err
}

func scanPasskeys(rows *sql.Rows) ([]Passkey, error) {
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		var p Passkey
		var used sql.NullTime
		if err := rows.Scan(&p.ID, &p.Username, &p.Name, &p.RPID, &p.CredID, &p.Credential, &p.CreatedAt, &used); err != nil {
			return nil, err
		}
		if used.Valid {
			v := used.Time
			p.LastUsedAt = &v
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

const passkeyCols = `id, username, name, rp_id, cred_id, credential, created_at, last_used_at`

// ListPasskeys lists a user's passkeys.
func (db *DB) ListPasskeys(username string) ([]Passkey, error) {
	rows, err := db.conn.Query(`SELECT `+passkeyCols+` FROM passkeys WHERE username = ? ORDER BY id`, username)
	if err != nil {
		return nil, err
	}
	return scanPasskeys(rows)
}

// AddPasskey stores a new credential.
func (db *DB) AddPasskey(p *Passkey) error {
	res, err := db.conn.Exec(`INSERT INTO passkeys (username, name, rp_id, cred_id, credential) VALUES (?, ?, ?, ?, ?)`,
		p.Username, p.Name, p.RPID, p.CredID, p.Credential)
	if err != nil {
		return err
	}
	p.ID, _ = res.LastInsertId()
	return nil
}

// UpdatePasskeyCredential saves the credential after a sign-in (sign counter, flags).
func (db *DB) UpdatePasskeyCredential(id int64, credential string) error {
	_, err := db.conn.Exec(`UPDATE passkeys SET credential = ?, last_used_at = CURRENT_TIMESTAMP WHERE id = ?`, credential, id)
	return err
}

// DeletePasskey removes one of the user's passkeys.
func (db *DB) DeletePasskey(id int64, username string) (bool, error) {
	res, err := db.conn.Exec(`DELETE FROM passkeys WHERE id = ? AND username = ?`, id, username)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteUserPasskeys removes every passkey of a user.
func (db *DB) DeleteUserPasskeys(username string) error {
	if _, err := db.conn.Exec(`DELETE FROM passkeys WHERE username = ?`, username); err != nil {
		return err
	}
	_, err := db.conn.Exec(`DELETE FROM passkey_users WHERE username = ?`, username)
	return err
}

// PasskeyUsers returns the usernames that have at least one passkey.
func (db *DB) PasskeyUsers() map[string]int {
	out := map[string]int{}
	rows, err := db.conn.Query(`SELECT username, COUNT(*) FROM passkeys GROUP BY username`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var u string
		var n int
		if rows.Scan(&u, &n) == nil {
			out[u] = n
		}
	}
	return out
}
