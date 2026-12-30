package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/opnsense"
)

// applyOPNsense takes over the web ports set on the CMDdy page in OPNsense. When they were
// just turned on, changed or turned off, hosts that listed the old main ports in their
// listening ports table and tunnel forwards that lead to them move to the new ones.
func applyOPNsense(configFile string, gen *caddyfile.Generator, db *database.DB) error {
	w, err := opnsense.Load(configFile)
	if err != nil {
		return err
	}
	ownHTTP, ownHTTPS := gen.MainPorts() // without OPNsense's settings
	gen.SetOPNsense(w)
	newHTTP, newHTTPS := gen.MainPorts()
	now := ""
	if w != nil {
		now = fmt.Sprintf("%d/%d", w.HTTPPort, w.HTTPSPort)
	}
	// follow moves what still names the ports recorded under key. Hosts and tunnels have
	// their own record: versions up to 2026.12.30.0237 moved only the hosts.
	follow := func(key string, move func(oldHTTP, oldHTTPS, newHTTP, newHTTPS int) error) error {
		last, _, err := db.GetState(key)
		if err != nil || last == now {
			return err
		}
		oldHTTP, oldHTTPS := ownHTTP, ownHTTPS
		if last != "" {
			if _, err := fmt.Sscanf(last, "%d/%d", &oldHTTP, &oldHTTPS); err != nil {
				return fmt.Errorf("stored ports %q: %w", last, err)
			}
		} else if key == database.StateOPNsenseTunnelPorts {
			// Forwards can still name the package's ports after Settings > Caddy changed them.
			defHTTP, defHTTPS := gen.DefaultPorts()
			if err := move(defHTTP, defHTTPS, newHTTP, newHTTPS); err != nil {
				return err
			}
		}
		if err := move(oldHTTP, oldHTTPS, newHTTP, newHTTPS); err != nil {
			return err
		}
		return db.SetState(key, now)
	}
	if err := follow(database.StateOPNsensePorts, db.MoveMainPorts); err != nil {
		return err
	}
	return follow(database.StateOPNsenseTunnelPorts, db.MoveTunnelPorts)
}

// cliOPNsenseCheck prints what the port switch must know before it restarts CMDdy:
// unapplied changes would keep the old ports, and Caddy must start together with CMDdy.
func cliOPNsenseCheck(args []string, stdout, stderr io.Writer) error {
	f := newCLIFlags("opnsense-check", stderr, false)
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := cliConfig(*f.config, *f.dataDir)
	if err != nil {
		return err
	}
	db, err := database.New(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()
	gs, err := db.GetGlobalSettings()
	if err != nil {
		return err
	}
	hosts, err := db.ListHosts()
	if err != nil {
		return err
	}
	pending := gs.PendingReload
	for i := range hosts {
		pending = pending || hosts[i].Pending
	}
	return json.NewEncoder(stdout).Encode(map[string]bool{"pending": pending, "auto_start": gs.AutoStartCaddy})
}
