package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Cerothen/CMDdy/internal/models"
)

// unmovedIDs returns the hosts that keep their order relative to each other in a reorder:
// the longest increasing run of old positions. Every other host was moved.
func unmovedIDs(ids []int64, before map[int64]int) map[int64]bool {
	type item struct {
		id  int64
		pos int
	}
	var seq []item
	for _, id := range ids {
		if p, ok := before[id]; ok {
			seq = append(seq, item{id, p})
		}
	}
	// Longest increasing subsequence (patience sorting, O(n log n)).
	tails := []int{} // index into seq of the smallest tail for each length
	prev := make([]int, len(seq))
	for i, it := range seq {
		lo, hi := 0, len(tails)
		for lo < hi {
			m := (lo + hi) / 2
			if seq[tails[m]].pos < it.pos {
				lo = m + 1
			} else {
				hi = m
			}
		}
		prev[i] = -1
		if lo > 0 {
			prev[i] = tails[lo-1]
		}
		if lo == len(tails) {
			tails = append(tails, i)
		} else {
			tails[lo] = i
		}
	}
	out := map[int64]bool{}
	if len(tails) > 0 {
		for i := tails[len(tails)-1]; i >= 0; i = prev[i] {
			out[seq[i].id] = true
		}
	}
	return out
}

// appliedHost is a host and its routes as last applied.
type appliedHost struct {
	Host   models.Host    `json:"host"`
	Routes []models.Route `json:"routes"`
}

// RecordAppliedHosts stores every host and its routes as applied now. With onlyMissing,
// only hosts without a record that have no unapplied changes are added (first start after
// an upgrade).
func (db *DB) RecordAppliedHosts(onlyMissing bool) error {
	hosts, err := db.ListHosts()
	if err != nil {
		return err
	}
	// Read everything before the transaction: the database has one connection, so a
	// query made while the transaction holds it would wait forever.
	have := map[int64]bool{}
	if onlyMissing {
		have = db.AppliedHostIDs()
	}
	type rec struct {
		id   int64
		data string
	}
	recs := make([]rec, 0, len(hosts))
	for i := range hosts {
		if onlyMissing && (have[hosts[i].ID] || hosts[i].Pending) {
			continue
		}
		routes, err := db.ListRoutesByHost(hosts[i].ID)
		if err != nil {
			return err
		}
		hosts[i].Pending = false
		data, err := db.sealJSON(appliedHost{Host: hosts[i], Routes: routes})
		if err != nil {
			return err
		}
		recs = append(recs, rec{hosts[i].ID, data})
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !onlyMissing {
		if _, err := tx.Exec(`DELETE FROM host_applied`); err != nil {
			return err
		}
	}
	for _, r := range recs {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO host_applied (host_id, data) VALUES (?, ?)`, r.id, r.data); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AppliedHostIDs lists the hosts that have an applied version to revert to.
func (db *DB) AppliedHostIDs() map[int64]bool {
	out := map[int64]bool{}
	rows, err := db.conn.Query(`SELECT host_id FROM host_applied`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out[id] = true
		}
	}
	return out
}

// ErrNotApplied: the host was never applied, so there is nothing to revert to.
var ErrNotApplied = errors.New("this host has not been applied yet, so there is nothing to revert to")

// RevertHost puts a host and its routes back to how they were last applied and clears
// its pending flag. The host keeps its place relative to the hosts around it as applied.
func (db *DB) RevertHost(id int64) (*models.Host, error) {
	var raw string
	err := db.conn.QueryRow(`SELECT data FROM host_applied WHERE host_id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotApplied
	}
	if err != nil {
		return nil, err
	}
	plain, err := db.open(raw)
	if err != nil {
		return nil, err
	}
	var a appliedHost
	if err := json.Unmarshal([]byte(plain), &a); err != nil {
		return nil, fmt.Errorf("applied host: %w", err)
	}
	h := a.Host
	h.ID = id
	if err := db.UpdateHost(&h); err != nil {
		return nil, err
	}
	// Routes: drop the current ones and put the applied ones back with their ids.
	if _, err := db.conn.Exec(`DELETE FROM routes WHERE host_id = ?`, id); err != nil {
		return nil, err
	}
	for i := range a.Routes {
		r := a.Routes[i]
		oldID := r.ID
		r.HostID = id
		newID, err := db.CreateRoute(&r)
		if err != nil {
			return nil, err
		}
		if oldID > 0 && oldID != newID {
			_, _ = db.conn.Exec(`UPDATE routes SET id = ? WHERE id = ? AND NOT EXISTS (SELECT 1 FROM routes WHERE id = ?)`, oldID, newID, oldID)
		}
	}
	// Back to its applied position: renumber with the host placed by its applied sort order.
	if hosts, err := db.ListHosts(); err == nil {
		ids := make([]int64, 0, len(hosts))
		for _, x := range hosts {
			ids = append(ids, x.ID)
		}
		for i, x := range ids {
			_, _ = db.conn.Exec(`UPDATE hosts SET sort_order = ? WHERE id = ?`, i, x)
		}
	}
	if _, err := db.conn.Exec(`UPDATE hosts SET pending = 0 WHERE id = ?`, id); err != nil {
		return nil, err
	}
	return db.GetHost(id)
}
