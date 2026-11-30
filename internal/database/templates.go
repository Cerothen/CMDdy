package database

import (
	"encoding/json"

	"github.com/Cerothen/CMDdy/internal/models"
)

const templateCols = `id, kind, name, description, variables, body, created_at, updated_at`

func scanTemplate(sc interface{ Scan(...interface{}) error }) (*models.Template, error) {
	var t models.Template
	var vars, body string
	if err := sc.Scan(&t.ID, &t.Kind, &t.Name, &t.Description, &vars, &body, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(vars), &t.Variables)
	if t.Variables == nil {
		t.Variables = []models.TemplateVar{}
	}
	t.Body = json.RawMessage(body)
	return &t, nil
}

// ListTemplates returns the saved templates.
func (db *DB) ListTemplates() ([]models.Template, error) {
	rows, err := db.conn.Query(`SELECT ` + templateCols + ` FROM templates ORDER BY kind, name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Template{}
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// GetTemplate returns one saved template.
func (db *DB) GetTemplate(id int64) (*models.Template, error) {
	return scanTemplate(db.conn.QueryRow(`SELECT `+templateCols+` FROM templates WHERE id = ?`, id))
}

// SaveTemplate inserts (ID 0) or updates a template.
func (db *DB) SaveTemplate(t *models.Template) error {
	vars, _ := json.Marshal(t.Variables)
	if t.ID == 0 {
		res, err := db.conn.Exec(`INSERT INTO templates (kind, name, description, variables, body) VALUES (?, ?, ?, ?, ?)`,
			t.Kind, t.Name, t.Description, string(vars), string(t.Body))
		if err != nil {
			return err
		}
		t.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := db.conn.Exec(`UPDATE templates SET kind = ?, name = ?, description = ?, variables = ?, body = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		t.Kind, t.Name, t.Description, string(vars), string(t.Body), t.ID)
	return err
}

// DeleteTemplate removes a saved template.
func (db *DB) DeleteTemplate(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM templates WHERE id = ?`, id)
	return err
}
