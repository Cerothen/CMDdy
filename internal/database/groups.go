package database

import (
	"encoding/json"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

func splitSections(s string) []string {
	out := []string{}
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// GetUserAccess returns a user's feature levels, flags and groups.
func (db *DB) GetUserAccess(userID int64) models.UserAccess {
	a := models.UserAccess{Features: map[string]string{}, Flags: []string{}, Groups: []int64{}}
	var f, fl, g string
	if err := db.conn.QueryRow(`SELECT features, flags, groups_json FROM user_access WHERE user_id = ?`, userID).Scan(&f, &fl, &g); err != nil {
		return a
	}
	_ = json.Unmarshal([]byte(f), &a.Features)
	_ = json.Unmarshal([]byte(fl), &a.Flags)
	_ = json.Unmarshal([]byte(g), &a.Groups)
	if a.Features == nil {
		a.Features = map[string]string{}
	}
	return a
}

// SaveUserAccess stores a user's feature levels, flags and groups.
func (db *DB) SaveUserAccess(userID int64, a models.UserAccess) error {
	a.Features = models.NormalizeFeatures(a.Features)
	a.Flags = models.NormalizeFlags(a.Flags)
	if a.Groups == nil {
		a.Groups = []int64{}
	}
	f, _ := json.Marshal(a.Features)
	fl, _ := json.Marshal(a.Flags)
	g, _ := json.Marshal(a.Groups)
	_, err := db.conn.Exec(`INSERT INTO user_access (user_id, features, flags, groups_json) VALUES (?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET features = excluded.features, flags = excluded.flags, groups_json = excluded.groups_json`,
		userID, string(f), string(fl), string(g))
	return err
}

// ListGroups returns every user group with its members.
func (db *DB) ListGroups() ([]models.UserGroup, error) {
	rows, err := db.conn.Query(`SELECT id, name, description, features, flags, tags FROM user_groups ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	var out []models.UserGroup
	for rows.Next() {
		var g models.UserGroup
		var f, fl, t string
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &f, &fl, &t); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(f), &g.Features)
		_ = json.Unmarshal([]byte(fl), &g.Flags)
		_ = json.Unmarshal([]byte(t), &g.Tags)
		if g.Features == nil {
			g.Features = map[string]string{}
		}
		if g.Flags == nil {
			g.Flags = []string{}
		}
		if g.Tags == nil {
			g.Tags = []models.TagGrant{}
		}
		g.Members = []int64{}
		out = append(out, g)
	}
	rows.Close()
	// Members come from user_access.
	urows, err := db.conn.Query(`SELECT user_id, groups_json FROM user_access`)
	if err == nil {
		for urows.Next() {
			var uid int64
			var gj string
			if urows.Scan(&uid, &gj) != nil {
				continue
			}
			var ids []int64
			_ = json.Unmarshal([]byte(gj), &ids)
			for _, id := range ids {
				for i := range out {
					if out[i].ID == id {
						out[i].Members = append(out[i].Members, uid)
					}
				}
			}
		}
		urows.Close()
	}
	return out, nil
}

func normalizeGroup(g *models.UserGroup) {
	g.Name = strings.TrimSpace(g.Name)
	g.Features = models.NormalizeFeatures(g.Features)
	g.Flags = models.NormalizeFlags(g.Flags)
	tags := []models.TagGrant{}
	for _, t := range g.Tags {
		t.Tag = strings.TrimSpace(t.Tag)
		t.Permission = strings.ToLower(strings.TrimSpace(t.Permission))
		if t.Tag == "" || (t.Permission != "view" && t.Permission != "edit") {
			continue
		}
		t.Sections = models.NormalizeSections(t.Sections)
		if t.Permission == "view" {
			t.Sections = []string{}
		}
		tags = append(tags, t)
	}
	g.Tags = tags
}

// SaveGroup creates (ID 0) or updates a group and sets its members.
func (db *DB) SaveGroup(g *models.UserGroup) error {
	normalizeGroup(g)
	f, _ := json.Marshal(g.Features)
	fl, _ := json.Marshal(g.Flags)
	t, _ := json.Marshal(g.Tags)
	if g.ID == 0 {
		res, err := db.conn.Exec(`INSERT INTO user_groups (name, description, features, flags, tags) VALUES (?, ?, ?, ?, ?)`, g.Name, g.Description, string(f), string(fl), string(t))
		if err != nil {
			return err
		}
		g.ID, _ = res.LastInsertId()
	} else if _, err := db.conn.Exec(`UPDATE user_groups SET name = ?, description = ?, features = ?, flags = ?, tags = ? WHERE id = ?`, g.Name, g.Description, string(f), string(fl), string(t), g.ID); err != nil {
		return err
	}
	if g.Members == nil {
		return nil
	}
	members := map[int64]bool{}
	for _, m := range g.Members {
		members[m] = true
	}
	users, err := db.ListUsers()
	if err != nil {
		return err
	}
	for _, u := range users {
		a := db.GetUserAccess(u.ID)
		has := false
		var keep []int64
		for _, id := range a.Groups {
			if id == g.ID {
				has = true
				continue
			}
			keep = append(keep, id)
		}
		if members[u.ID] {
			keep = append(keep, g.ID)
		}
		if has != members[u.ID] {
			a.Groups = keep
			if err := db.SaveUserAccess(u.ID, a); err != nil {
				return err
			}
		}
	}
	return nil
}

// DeleteGroup removes a group and takes it off every user.
func (db *DB) DeleteGroup(id int64) error {
	var name string
	if err := db.conn.QueryRow(`SELECT name FROM user_groups WHERE id = ?`, id).Scan(&name); err != nil {
		return err
	}
	users, _ := db.ListUsers()
	for _, u := range users {
		a := db.GetUserAccess(u.ID)
		var keep []int64
		for _, x := range a.Groups {
			if x != id {
				keep = append(keep, x)
			}
		}
		if len(keep) != len(a.Groups) {
			a.Groups = keep
			_ = db.SaveUserAccess(u.ID, a)
		}
	}
	_, err := db.conn.Exec(`DELETE FROM user_groups WHERE id = ?`, id)
	return err
}
