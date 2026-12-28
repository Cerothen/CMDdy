package database

import (
	"context"
	"database/sql"
)

// v20: fail2ban becomes a global "every host" setting that hosts inherit, enable or
// disable (hosts.fail2ban_mode "", "on", "off"). The global setting starts off, hosts
// that had fail2ban turned on get "on" and the rest inherit, so nothing changes until
// the global setting is turned on.
func migrateFail2BanMode(ctx context.Context, tx *sql.Tx) error {
	if err := addFail2BanModeColumns(tx); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE hosts SET fail2ban_mode = 'on' WHERE fail2ban_enabled = 1 AND fail2ban_mode = '' AND type != 'l4'`)
	return err
}

func addFail2BanModeColumns(tx *sql.Tx) error {
	if err := addColumnIfMissing(tx, "hosts", "fail2ban_mode", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	return addColumnIfMissing(tx, "global_settings", "fail2ban_all_hosts", "INTEGER NOT NULL DEFAULT 0")
}

// v21: the CrowdSec bouncer gets the same global setting and per-host mode as fail2ban
// (hosts.crowdsec_mode "", "on", "off"). Hosts that had it on get "on", the rest inherit
// the global setting, which starts off.
func migrateCrowdSecMode(ctx context.Context, tx *sql.Tx) error {
	if err := addCrowdSecModeColumns(tx); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE hosts SET crowdsec_mode = 'on' WHERE crowdsec_enabled = 1 AND crowdsec_mode = ''`)
	return err
}

func addCrowdSecModeColumns(tx *sql.Tx) error {
	if err := addColumnIfMissing(tx, "hosts", "crowdsec_mode", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	return addColumnIfMissing(tx, "global_settings", "crowdsec_all_hosts", "INTEGER NOT NULL DEFAULT 0")
}

// v30: CrowdSec AppSec, with the same global setting and per-host mode as the bouncer.
// It starts off everywhere.
func migrateAppSec(_ context.Context, tx *sql.Tx) error {
	if err := addColumnIfMissing(tx, "hosts", "appsec_mode", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	for _, c := range [][2]string{{"appsec_all_hosts", "INTEGER NOT NULL DEFAULT 0"}, {"appsec_url", "TEXT NOT NULL DEFAULT ''"},
		{"appsec_fail_open", "INTEGER NOT NULL DEFAULT 0"}} {
		if err := addColumnIfMissing(tx, "global_settings", c[0], c[1]); err != nil {
			return err
		}
	}
	return nil
}

// v22: a route's threat blocking (fail2ban, CrowdSec, country filter) gets its own
// inherit / own choice (routes.threat_override). Routes that had their own access control
// also had their own threat blocking, so they keep it.
func migrateRouteThreatOverride(ctx context.Context, tx *sql.Tx) error {
	if err := addColumnIfMissing(tx, "routes", "threat_override", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE routes SET threat_override = 1 WHERE access_override = 1`)
	return err
}
