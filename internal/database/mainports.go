package database

import (
	"fmt"
	"strconv"
)

// MoveMainPorts updates the listening ports tables of HTTP hosts after Caddy's main ports
// changed outside CMDdy: rows with an old main port get the new one. Nothing is marked as
// pending, because the caller applies the new ports to every host at once.
func (db *DB) MoveMainPorts(oldHTTP, oldHTTPS, newHTTP, newHTTPS int) error {
	from := map[string]string{"http": strconv.Itoa(oldHTTP), "https": strconv.Itoa(oldHTTPS)}
	to := map[string]string{"http": strconv.Itoa(newHTTP), "https": strconv.Itoa(newHTTPS)}
	hosts, err := db.ListHosts()
	if err != nil {
		return err
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for i := range hosts {
		h := &hosts[i]
		if h.Type == "l4" || len(h.Listeners) == 0 {
			continue
		}
		for j := range h.Listeners {
			if l := &h.Listeners[j]; l.Port == from[l.Scheme] {
				l.Port = to[l.Scheme]
			}
		}
		if err := h.NormalizeEndpoints(to["http"], to["https"]); err != nil {
			return fmt.Errorf("host %s: %w", h.Name, err)
		}
		if _, err := tx.Exec(`UPDATE hosts SET port_80=?, port_443=?, custom_ports=?, endpoints_config=? WHERE id=?`,
			h.Port80, h.Port443, h.CustomPorts, endpointsJSON(h), h.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
