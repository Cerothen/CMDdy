package database

import (
	"encoding/json"

	"github.com/Cerothen/CMDdy/internal/models"
)

// GetSiteListSettings returns what the Sites & Routes list shows for each host.
func (db *DB) GetSiteListSettings() models.SiteListSettings {
	s := models.DefaultSiteListSettings()
	db.getJSONSetting("site_list_settings", &s)
	return s
}

func (db *DB) SaveSiteListSettings(s models.SiteListSettings) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`UPDATE global_settings SET site_list_settings = ? WHERE id = 1`, string(b))
	return err
}
