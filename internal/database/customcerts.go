package database

import (
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Imported (custom) certificates: the files live in <data>/custom-certs; the table keeps
// their paths and what they cover, so hosts can pick one from a list.

func (db *DB) ListCustomCerts() ([]models.CustomCert, error) {
	rows, err := db.conn.Query(`SELECT id, name, cert_file, key_file, subject, names, issuer, not_before, not_after, created_at FROM custom_certs ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.CustomCert{}
	for rows.Next() {
		var c models.CustomCert
		var names string
		if err := rows.Scan(&c.ID, &c.Name, &c.CertFile, &c.KeyFile, &c.Subject, &names, &c.Issuer, &c.NotBefore, &c.NotAfter, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Names = []string{}
		for _, n := range strings.Split(names, ",") {
			if n = strings.TrimSpace(n); n != "" {
				c.Names = append(c.Names, n)
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (db *DB) GetCustomCert(id int64) (*models.CustomCert, error) {
	list, err := db.ListCustomCerts()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, nil
}

func (db *DB) CreateCustomCert(c *models.CustomCert) (int64, error) {
	res, err := db.conn.Exec(`INSERT INTO custom_certs (name, cert_file, key_file, subject, names, issuer, not_before, not_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Name, c.CertFile, c.KeyFile, c.Subject, strings.Join(c.Names, ","), c.Issuer, c.NotBefore, c.NotAfter)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetCustomCertFiles records where an imported certificate's files were written.
func (db *DB) SetCustomCertFiles(id int64, certFile, keyFile string) error {
	_, err := db.conn.Exec(`UPDATE custom_certs SET cert_file = ?, key_file = ? WHERE id = ?`, certFile, keyFile, id)
	return err
}

func (db *DB) DeleteCustomCert(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM custom_certs WHERE id = ?`, id)
	return err
}
