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
// listening ports table move to the new ones.
func applyOPNsense(configFile string, gen *caddyfile.Generator, db *database.DB) error {
	w, err := opnsense.Load(configFile)
	if err != nil {
		return err
	}
	last, _, err := db.GetState(database.StateOPNsensePorts)
	if err != nil {
		return err
	}
	oldHTTP, oldHTTPS := gen.MainPorts() // without OPNsense's settings
	if last != "" {
		if _, err := fmt.Sscanf(last, "%d/%d", &oldHTTP, &oldHTTPS); err != nil {
			return fmt.Errorf("stored ports %q: %w", last, err)
		}
	}
	gen.SetOPNsense(w)
	now := ""
	if w != nil {
		now = fmt.Sprintf("%d/%d", w.HTTPPort, w.HTTPSPort)
	}
	if now == last {
		return nil
	}
	newHTTP, newHTTPS := gen.MainPorts()
	if err := db.MoveMainPorts(oldHTTP, oldHTTPS, newHTTP, newHTTPS); err != nil {
		return err
	}
	return db.SetState(database.StateOPNsensePorts, now)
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
