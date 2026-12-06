package database

import (
	"database/sql"
	"encoding/json"
	"time"
)

// APIToken is a personal API token. Only the SHA-256 of the secret is stored. A token
// acts as its owner, limited to its scopes (feature -> view|edit) and, unless Admin is
// set, kept out of admin-only endpoints.
type APIToken struct {
	ID         int64             `json:"id"`
	Username   string            `json:"username"`
	Name       string            `json:"name"`
	Prefix     string            `json:"prefix"` // first characters, to recognise it
	Hash       string            `json:"-"`
	Scopes     map[string]string `json:"scopes"`
	Admin      bool              `json:"admin"`
	ExpiresAt  *time.Time        `json:"expires_at,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	LastUsedAt *time.Time        `json:"last_used_at,omitempty"`
	LastUsedIP string            `json:"last_used_ip,omitempty"`
}

const tokenCols = `id, username, name, prefix, hash, scopes, admin, expires_at, created_at, last_used_at, last_used_ip`

func scanToken(sc interface{ Scan(...interface{}) error }) (*APIToken, error) {
	var t APIToken
	var scopes string
	var exp, used sql.NullTime
	if err := sc.Scan(&t.ID, &t.Username, &t.Name, &t.Prefix, &t.Hash, &scopes, &t.Admin, &exp, &t.CreatedAt, &used, &t.LastUsedIP); err != nil {
		return nil, err
	}
	t.Scopes = map[string]string{}
	_ = json.Unmarshal([]byte(scopes), &t.Scopes)
	if exp.Valid {
		v := exp.Time
		t.ExpiresAt = &v
	}
	if used.Valid {
		v := used.Time
		t.LastUsedAt = &v
	}
	return &t, nil
}

// CreateAPIToken stores a new token.
func (db *DB) CreateAPIToken(t *APIToken) error {
	sc, _ := json.Marshal(t.Scopes)
	var exp interface{}
	if t.ExpiresAt != nil {
		exp = t.ExpiresAt.UTC()
	}
	res, err := db.conn.Exec(`INSERT INTO api_tokens (username, name, prefix, hash, scopes, admin, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		t.Username, t.Name, t.Prefix, t.Hash, string(sc), t.Admin, exp)
	if err != nil {
		return err
	}
	t.ID, _ = res.LastInsertId()
	return nil
}

// APITokenByHash finds a token by the hash of its secret.
func (db *DB) APITokenByHash(hash string) (*APIToken, error) {
	return scanToken(db.conn.QueryRow(`SELECT `+tokenCols+` FROM api_tokens WHERE hash = ?`, hash))
}

// ListAPITokens lists tokens ("" = every user's).
func (db *DB) ListAPITokens(username string) ([]APIToken, error) {
	q := `SELECT ` + tokenCols + ` FROM api_tokens`
	args := []interface{}{}
	if username != "" {
		q += ` WHERE username = ?`
		args = append(args, username)
	}
	rows, err := db.conn.Query(q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// DeleteAPIToken removes a token; username "" allows any owner.
func (db *DB) DeleteAPIToken(id int64, username string) (bool, error) {
	q, args := `DELETE FROM api_tokens WHERE id = ?`, []interface{}{id}
	if username != "" {
		q += ` AND username = ?`
		args = append(args, username)
	}
	res, err := db.conn.Exec(q, args...)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteUserAPITokens removes every token of a user (when the account is deleted or renamed).
func (db *DB) DeleteUserAPITokens(username string) error {
	_, err := db.conn.Exec(`DELETE FROM api_tokens WHERE username = ?`, username)
	return err
}

// TouchAPIToken records the last use (at most once a minute per token).
func (db *DB) TouchAPIToken(id int64, ip string) {
	_, _ = db.conn.Exec(`UPDATE api_tokens SET last_used_at = CURRENT_TIMESTAMP, last_used_ip = ?
		WHERE id = ? AND (last_used_at IS NULL OR last_used_at < datetime('now', '-60 seconds'))`, ip, id)
}
