package database

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

const accessCols = `id, name, description, rules, default_action, deny_action, use_client_ip, created_at, updated_at`

func scanAccessList(scan func(...interface{}) error) (models.AccessList, error) {
	var a models.AccessList
	var rules string
	err := scan(&a.ID, &a.Name, &a.Description, &rules, &a.DefaultAction, &a.DenyAction, &a.UseClientIP, &a.CreatedAt, &a.UpdatedAt)
	if err == nil {
		_ = json.Unmarshal([]byte(rules), &a.Rules)
	}
	if a.Rules == nil {
		a.Rules = []models.AccessRule{}
	}
	return a, err
}

// ListAccessLists returns every access list with the number of hosts using it.
func (db *DB) ListAccessLists() ([]models.AccessList, error) {
	rows, err := db.conn.Query(`SELECT ` + accessCols + ` FROM access_lists ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.AccessList{}
	for rows.Next() {
		a, err := scanAccessList(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		_ = db.conn.QueryRow(`SELECT COUNT(*) FROM hosts WHERE access_list_id = ?`, out[i].ID).Scan(&out[i].HostCount)
	}
	return out, nil
}

// GetAccessList returns one access list.
func (db *DB) GetAccessList(id int64) (*models.AccessList, error) {
	a, err := scanAccessList(db.conn.QueryRow(`SELECT `+accessCols+` FROM access_lists WHERE id = ?`, id).Scan)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// CreateAccessList stores a new access list.
func (db *DB) CreateAccessList(a *models.AccessList) (int64, error) {
	res, err := db.conn.Exec(`INSERT INTO access_lists (name, description, rules, default_action, deny_action, use_client_ip) VALUES (?, ?, ?, ?, ?, ?)`,
		a.Name, a.Description, marshalJSON(a.Rules), a.DefaultAction, a.DenyAction, a.UseClientIP)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateAccessList saves an access list and marks the hosts using it pending.
func (db *DB) UpdateAccessList(a *models.AccessList) error {
	_, err := db.conn.Exec(`UPDATE access_lists SET name=?, description=?, rules=?, default_action=?, deny_action=?, use_client_ip=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
		a.Name, a.Description, marshalJSON(a.Rules), a.DefaultAction, a.DenyAction, a.UseClientIP, a.ID)
	if err == nil {
		_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1 WHERE access_list_id = ?`, a.ID)
		_ = db.SetPendingReload(true)
	}
	return err
}

// DeleteAccessList removes an access list; hosts using it lose it (and become pending).
func (db *DB) DeleteAccessList(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM access_lists WHERE id = ?`, id)
	if err == nil {
		_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1, access_list_id = NULL WHERE access_list_id = ?`, id)
		_ = db.SetPendingReload(true)
	}
	return err
}

// ---------- JSON settings ----------

// GetRateLimitSettings returns the global rate limits.
func (db *DB) GetRateLimitSettings() models.RateLimitSettings {
	s := models.RateLimitSettings{Zones: []models.RateLimitZone{}}
	db.getJSONSetting("ratelimit_settings", &s)
	if s.Zones == nil {
		s.Zones = []models.RateLimitZone{}
	}
	return s
}

// SaveRateLimitSettings stores the global rate limits; every HTTP host becomes pending.
func (db *DB) SaveRateLimitSettings(s models.RateLimitSettings) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET ratelimit_settings = ?, pending_reload = 1 WHERE id = 1`, marshalJSON(s))
	return err
}

// GetRequestLogSettings returns the request history settings.
func (db *DB) GetRequestLogSettings() models.RequestLogSettings {
	s := models.DefaultRequestLogSettings()
	db.getJSONSetting("reqlog_settings", &s)
	return s.Normalized()
}

// SaveRequestLogSettings stores the request history settings.
func (db *DB) SaveRequestLogSettings(s models.RequestLogSettings) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET reqlog_settings = ? WHERE id = 1`, marshalJSON(s.Normalized()))
	return err
}

// GetSecurityConfig returns the caddy-security portals and policies.
func (db *DB) GetSecurityConfig() models.SecurityConfig {
	s := models.SecurityConfig{}
	db.getJSONSetting("security_config", &s)
	if s.Portals == nil {
		s.Portals = []models.SecurityPortal{}
	}
	if s.Policies == nil {
		s.Policies = []models.SecurityPolicy{}
	}
	return s
}

// SaveSecurityConfig stores the caddy-security config; the whole config needs an apply.
func (db *DB) SaveSecurityConfig(s models.SecurityConfig) error {
	sealed, err := db.sealJSON(s)
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`UPDATE global_settings SET security_config = ?, pending_reload = 1 WHERE id = 1`, sealed)
	if err == nil {
		_, _ = db.conn.Exec(`UPDATE hosts SET pending = 1 WHERE security_policy_id IS NOT NULL`)
	}
	return err
}

// GetTunnelSettings returns the SSH tunnel settings.
func (db *DB) GetTunnelSettings() models.TunnelSettings {
	s := models.DefaultTunnelSettings()
	db.getJSONSetting("tunnel_settings", &s)
	return s.Normalized()
}

// SaveTunnelSettings stores the SSH tunnel settings. LAN-only rules change while a tunnel is
// on (tunnelled visitors arrive from 127.0.0.1), so the configuration becomes pending.
func (db *DB) SaveTunnelSettings(s models.TunnelSettings) error {
	if tunnelCaddyKey(db.GetTunnelSettings()) == tunnelCaddyKey(s) {
		return db.SaveTunnelSettingsQuiet(s)
	}
	sealed, err := db.sealJSON(s)
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`UPDATE global_settings SET tunnel_settings = ?, pending_reload = 1 WHERE id = 1`, sealed)
	return err
}

// tunnelCaddyKey is the part of the tunnel settings the Caddyfile depends on.
func tunnelCaddyKey(s models.TunnelSettings) string {
	k := fmt.Sprintf("%v|%v|", s.Enabled, s.PassesClientIP())
	for _, f := range s.Forwards {
		k += fmt.Sprintf("%d,", f.LocalPort)
	}
	return k
}

// SaveTunnelSettingsQuiet stores the settings without marking the configuration pending.
func (db *DB) SaveTunnelSettingsQuiet(s models.TunnelSettings) error {
	sealed, err := db.sealJSON(s)
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`UPDATE global_settings SET tunnel_settings = ? WHERE id = 1`, sealed)
	return err
}

// GetStatsAPISettings returns the statistics API settings.
func (db *DB) GetStatsAPISettings() models.StatsAPISettings {
	s := models.DefaultStatsAPISettings()
	db.getJSONSetting("stats_api_settings", &s)
	return s.Normalized()
}

// SaveStatsAPISettings stores the statistics API settings (no Caddyfile change).
func (db *DB) SaveStatsAPISettings(s models.StatsAPISettings) error {
	sealed, err := db.sealJSON(s.Normalized())
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`UPDATE global_settings SET stats_api_settings = ? WHERE id = 1`, sealed)
	return err
}

// GetStatusPageSettings returns the public status page settings.
func (db *DB) GetStatusPageSettings() models.StatusPageSettings {
	s := models.DefaultStatusPageSettings()
	db.getJSONSetting("status_page_settings", &s)
	return s.Normalized()
}

// SaveStatusPageSettings stores the status page settings. The page is published by its
// status host, whose own changes mark it pending.
func (db *DB) SaveStatusPageSettings(s models.StatusPageSettings) error {
	s = s.Normalized()
	_, err := db.conn.Exec(`UPDATE global_settings SET status_page_settings = ? WHERE id = 1`, marshalJSON(s))
	return err
}

// SetHostStatusPage stores a host's status page entry. The status page is a file CMDdy
// rewrites, so this doesn't change the Caddyfile and doesn't mark the host pending.
func (db *DB) SetHostStatusPage(id int64, sp models.HostStatusPage) error {
	_, err := db.conn.Exec(`UPDATE hosts SET status_page_config = ? WHERE id = ?`, marshalJSON(sp), id)
	return err
}

// SetHostEnabled switches a host on or off and marks it pending.
func (db *DB) SetHostEnabled(id int64, on bool) error {
	if _, err := db.conn.Exec(`UPDATE hosts SET enabled = ?, pending = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, on, id); err != nil {
		return err
	}
	return db.SetPendingReload(true)
}

// MigrateStatusPageHosts moves the old global host list and public names of the status page
// onto the hosts (Host.StatusPage), once. A list that named hosts becomes "none by default"
// with those hosts shown, so the page keeps showing the same services.
func (db *DB) MigrateStatusPageHosts() error {
	s := db.GetStatusPageSettings()
	if len(s.HostIDs) == 0 && len(s.Names) == 0 {
		return nil
	}
	hosts, err := db.ListHosts()
	if err != nil {
		return err
	}
	listed := map[int64]bool{}
	for _, id := range s.HostIDs {
		listed[id] = true
	}
	for i := range hosts {
		x := &hosts[i]
		sp := x.StatusPage
		changed := false
		if listed[x.ID] && sp.Include == "" {
			sp.Include, changed = "show", true
		}
		if n := strings.TrimSpace(s.Names[strconv.FormatInt(x.ID, 10)]); n != "" && sp.Name == "" {
			sp.Name, changed = n, true
		}
		if changed {
			if _, err := db.conn.Exec(`UPDATE hosts SET status_page_config = ? WHERE id = ?`, marshalJSON(sp), x.ID); err != nil {
				return err
			}
		}
	}
	if len(s.HostIDs) > 0 {
		s.DefaultInclude = "none"
	}
	s.HostIDs, s.Names = nil, nil
	_, err = db.conn.Exec(`UPDATE global_settings SET status_page_settings = ? WHERE id = 1`, marshalJSON(s.Normalized()))
	return err
}

// GetUpdateSettings returns the settings of CMDdy's own update check.
func (db *DB) GetUpdateSettings() models.UpdateSettings {
	s := models.DefaultUpdateSettings()
	db.getJSONSetting("update_settings", &s)
	return s.Normalized()
}

// SaveUpdateSettings stores the settings of CMDdy's own update check.
func (db *DB) SaveUpdateSettings(s models.UpdateSettings) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET update_settings = ? WHERE id = 1`, marshalJSON(s.Normalized()))
	return err
}

// GetSSOSettings returns the single sign-on settings for CMDdy's own sign-in.
func (db *DB) GetSSOSettings() models.SSOSettings {
	var s models.SSOSettings
	db.getJSONSetting("sso_settings", &s)
	return s.Normalized()
}

// SaveSSOSettings stores the single sign-on settings (no Caddyfile change).
func (db *DB) SaveSSOSettings(s models.SSOSettings) error {
	sealed, err := db.sealJSON(s.Normalized())
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`UPDATE global_settings SET sso_settings = ? WHERE id = 1`, sealed)
	return err
}

// GetWAFSettings returns the global firewall defaults.
func (db *DB) GetWAFSettings() models.WAFSettings {
	s := models.DefaultWAF()
	db.getJSONSetting("waf_settings", &s)
	_ = s.Validate(true)
	return s
}

// SaveWAFSettings stores the global firewall defaults (marks the configuration pending).
func (db *DB) SaveWAFSettings(s models.WAFSettings) error {
	if _, err := db.conn.Exec(`UPDATE global_settings SET waf_settings = ? WHERE id = 1`, marshalJSON(s)); err != nil {
		return err
	}
	return db.SetPendingReload(true)
}
