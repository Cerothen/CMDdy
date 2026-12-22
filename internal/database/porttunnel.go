package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Port tunnel tables: CMDdy's WireGuard interface, the installed WireGuard agents and the
// forwarded ports (with the agents that open each one). Keys are sealed like other secrets.

// v24: WireGuard interface and agents; tunnel forwards move out of the settings blob.
func migratePortTunnel(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS wg_interface (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			private_key TEXT NOT NULL,
			public_key TEXT NOT NULL,
			subnet TEXT NOT NULL,
			created_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS wg_agents (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL DEFAULT '',
			os_arch TEXT NOT NULL,
			host TEXT NOT NULL,
			udp_port INTEGER NOT NULL CHECK (udp_port BETWEEN 1 AND 65535),
			tunnel_ip TEXT NOT NULL UNIQUE,
			enabled INTEGER NOT NULL DEFAULT 1,
			private_key TEXT NOT NULL,
			public_key TEXT NOT NULL,
			ssh_host_key TEXT NOT NULL,
			ssh_client_key TEXT NOT NULL,
			server_key TEXT NOT NULL DEFAULT '',
			built_at INTEGER NOT NULL DEFAULT 0,
			agent_version TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS tunnel_forwards (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			sort INTEGER NOT NULL DEFAULT 0,
			protocol TEXT NOT NULL DEFAULT 'tcp' CHECK (protocol IN ('tcp', 'udp')),
			remote_bind TEXT NOT NULL DEFAULT '',
			remote_port INTEGER NOT NULL,
			local_port INTEGER NOT NULL,
			dest_host TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS tunnel_forward_agents (
			forward_id INTEGER NOT NULL REFERENCES tunnel_forwards(id) ON DELETE CASCADE,
			agent_id INTEGER NOT NULL REFERENCES wg_agents(id) ON DELETE CASCADE,
			PRIMARY KEY (forward_id, agent_id)
		)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	// Move the forwards out of the sealed settings blob (a new install gets HTTP and HTTPS).
	s := models.DefaultTunnelSettings()
	var raw string
	_ = tx.QueryRowContext(ctx, `SELECT tunnel_settings FROM global_settings WHERE id = 1`).Scan(&raw)
	db := dbFromContext(ctx)
	if strings.TrimSpace(raw) != "" && db != nil {
		plain, err := db.open(raw)
		if err != nil {
			return err
		}
		s = models.TunnelSettings{}
		if err := json.Unmarshal([]byte(plain), &s); err != nil {
			return err
		}
		s.Forwards = s.Normalized().Forwards
		rest := s
		rest.Forwards = nil
		sealed, err := db.sealJSON(rest)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE global_settings SET tunnel_settings = ? WHERE id = 1`, sealed); err != nil {
			return err
		}
	}
	return insertForwards(ctx, tx, s.Forwards)
}

// v25: agents shared by several CMDdy instances.
func migrateSharedAgents(_ context.Context, tx *sql.Tx) error {
	if err := addColumnIfMissing(tx, "wg_agents", "kind", "TEXT NOT NULL DEFAULT 'dedicated'"); err != nil {
		return err
	}
	return addColumnIfMissing(tx, "wg_agents", "catch_all", "INTEGER NOT NULL DEFAULT 0")
}

// v26: agents reached over a WebSocket instead of WireGuard.
func migrateAgentTransport(_ context.Context, tx *sql.Tx) error {
	if err := addColumnIfMissing(tx, "wg_agents", "transport", "TEXT NOT NULL DEFAULT 'wireguard'"); err != nil {
		return err
	}
	return addColumnIfMissing(tx, "wg_agents", "ws_path", "TEXT NOT NULL DEFAULT ''")
}

func insertForwards(ctx context.Context, tx *sql.Tx, fwd []models.TunnelForward) error {
	for i, f := range fwd {
		proto := f.Protocol
		if proto != "udp" {
			proto = "tcp"
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO tunnel_forwards (sort, protocol, remote_bind, remote_port, local_port, dest_host, note) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			i, proto, f.RemoteBind, f.RemotePort, f.LocalPort, f.DestHost, f.Note)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		for _, a := range f.Agents {
			// Agents deleted meanwhile are skipped.
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO tunnel_forward_agents (forward_id, agent_id) SELECT ?, id FROM wg_agents WHERE id = ?`, id, a); err != nil {
				return err
			}
		}
	}
	return nil
}

// tunnelForwards reads the forwarded ports in order.
func (db *DB) tunnelForwards() []models.TunnelForward {
	out := []models.TunnelForward{}
	rows, err := db.conn.Query(`SELECT id, protocol, remote_bind, remote_port, local_port, dest_host, note FROM tunnel_forwards ORDER BY sort, id`)
	if err != nil {
		return out
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var f models.TunnelForward
		if rows.Scan(&id, &f.Protocol, &f.RemoteBind, &f.RemotePort, &f.LocalPort, &f.DestHost, &f.Note) == nil {
			f.Agents = []int64{}
			ids = append(ids, id)
			out = append(out, f)
		}
	}
	rows.Close()
	idx := map[int64]int{}
	for i, id := range ids {
		idx[id] = i
	}
	links, err := db.conn.Query(`SELECT forward_id, agent_id FROM tunnel_forward_agents ORDER BY agent_id`)
	if err != nil {
		return out
	}
	defer links.Close()
	for links.Next() {
		var fid, aid int64
		if links.Scan(&fid, &aid) == nil {
			if i, ok := idx[fid]; ok {
				out[i].Agents = append(out[i].Agents, aid)
			}
		}
	}
	return out
}

// saveTunnel stores the settings blob (without the forwards) and the forwards table.
func (db *DB) saveTunnel(s models.TunnelSettings, pending bool) error {
	rest := s
	rest.Forwards = nil
	sealed, err := db.sealJSON(rest)
	if err != nil {
		return err
	}
	ctx := context.Background()
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := `UPDATE global_settings SET tunnel_settings = ? WHERE id = 1`
	if pending {
		q = `UPDATE global_settings SET tunnel_settings = ?, pending_reload = 1 WHERE id = 1`
	}
	if _, err := tx.ExecContext(ctx, q, sealed); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_forwards`); err != nil {
		return err
	}
	if err := insertForwards(ctx, tx, s.Forwards); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------- WireGuard interface ----------

// HostAddr returns the n-th host address of a subnet (1 = the first host).
func HostAddr(subnet string, n int) (netip.Addr, error) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return netip.Addr{}, err
	}
	a := p.Masked().Addr()
	for i := 0; i < n; i++ {
		a = a.Next()
	}
	if !p.Contains(a) || !a.IsValid() {
		return netip.Addr{}, fmt.Errorf("subnet %s has no host number %d", subnet, n)
	}
	// The last address of an IPv4 subnet is its broadcast address.
	if a.Is4() && !p.Contains(a.Next()) {
		return netip.Addr{}, fmt.Errorf("subnet %s is full", subnet)
	}
	return a, nil
}

// GetWGInterface returns CMDdy's WireGuard interface (ok false before it is created).
func (db *DB) GetWGInterface() (models.WGInterface, bool) {
	var w models.WGInterface
	var created int64
	err := db.conn.QueryRow(`SELECT private_key, public_key, subnet, created_at FROM wg_interface WHERE id = 1`).Scan(&w.PrivateKey, &w.PublicKey, &w.Subnet, &created)
	if err != nil {
		return w, false
	}
	if w.PrivateKey, err = db.open(w.PrivateKey); err != nil {
		return w, false
	}
	w.CreatedAt = time.Unix(created, 0).UTC()
	if a, err := HostAddr(w.Subnet, 1); err == nil {
		w.Address = a.String()
	}
	return w, true
}

// SaveWGInterface creates or replaces the interface. Replacing it gives every agent a
// new tunnel address in the (possibly new) subnet; their builds become out of sync.
func (db *DB) SaveWGInterface(w models.WGInterface) error {
	if _, err := netip.ParsePrefix(w.Subnet); err != nil {
		return fmt.Errorf("subnet: %w", err)
	}
	sealed, err := db.seal(w.PrivateKey)
	if err != nil {
		return err
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO wg_interface (id, private_key, public_key, subnet, created_at) VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET private_key = excluded.private_key, public_key = excluded.public_key, subnet = excluded.subnet, created_at = excluded.created_at`,
		sealed, w.PublicKey, w.Subnet, time.Now().Unix()); err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT id FROM wg_agents ORDER BY id`)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	// Two passes so the UNIQUE tunnel_ip never sees two agents on one address.
	for _, id := range ids {
		if _, err := tx.Exec(`UPDATE wg_agents SET tunnel_ip = ? WHERE id = ?`, fmt.Sprintf("renumber-%d", id), id); err != nil {
			return err
		}
	}
	for i, id := range ids {
		a, err := HostAddr(w.Subnet, i+2)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE wg_agents SET tunnel_ip = ? WHERE id = ?`, a.String(), id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------- WireGuard agents ----------

const agentCols = `id, name, os_arch, host, udp_port, tunnel_ip, enabled, private_key, public_key, ssh_host_key, ssh_client_key, server_key, built_at, agent_version, created_at, kind, catch_all, transport, ws_path`

func (db *DB) scanAgent(sc interface{ Scan(...any) error }) (models.WGAgent, error) {
	var a models.WGAgent
	var built, created int64
	if err := sc.Scan(&a.ID, &a.Name, &a.OSArch, &a.Host, &a.UDPPort, &a.TunnelIP, &a.Enabled, &a.PrivateKey, &a.PublicKey, &a.SSHHostKey, &a.SSHClientKey, &a.ServerKey, &built, &a.AgentVersion, &created, &a.Kind, &a.CatchAll, &a.Transport, &a.WSPath); err != nil {
		return a, err
	}
	var err error
	for _, p := range []*string{&a.PrivateKey, &a.SSHHostKey, &a.SSHClientKey} {
		if *p, err = db.open(*p); err != nil {
			return a, err
		}
	}
	if built > 0 {
		a.BuiltAt = time.Unix(built, 0).UTC()
	}
	a.CreatedAt = time.Unix(created, 0).UTC()
	return a, nil
}

// ListWGAgents returns every agent, oldest first.
func (db *DB) ListWGAgents() ([]models.WGAgent, error) {
	rows, err := db.conn.Query(`SELECT ` + agentCols + ` FROM wg_agents ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.WGAgent{}
	for rows.Next() {
		a, err := db.scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetWGAgent returns one agent.
func (db *DB) GetWGAgent(id int64) (models.WGAgent, error) {
	a, err := db.scanAgent(db.conn.QueryRow(`SELECT `+agentCols+` FROM wg_agents WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// ErrNotFound is returned for a row that does not exist.
var ErrNotFound = errors.New("not found")

// CreateWGAgent stores a new agent with the next free tunnel address of the subnet.
func (db *DB) CreateWGAgent(a models.WGAgent) (models.WGAgent, error) {
	w, ok := db.GetWGInterface()
	if !ok {
		return a, errors.New("the WireGuard interface does not exist yet")
	}
	used := map[string]bool{}
	agents, err := db.ListWGAgents()
	if err != nil {
		return a, err
	}
	for _, x := range agents {
		used[x.TunnelIP] = true
	}
	for n := 2; ; n++ {
		ip, err := HostAddr(w.Subnet, n)
		if err != nil {
			return a, fmt.Errorf("no free tunnel address in %s", w.Subnet)
		}
		if !used[ip.String()] {
			a.TunnelIP = ip.String()
			break
		}
	}
	sealed := make([]string, 3)
	for i, v := range []string{a.PrivateKey, a.SSHHostKey, a.SSHClientKey} {
		if sealed[i], err = db.seal(v); err != nil {
			return a, err
		}
	}
	if a.Kind != models.AgentShared {
		a.Kind = models.AgentDedicated
	}
	if a.Transport != models.AgentWebSocket {
		a.Transport, a.WSPath = models.AgentWireGuard, ""
	}
	now := time.Now()
	res, err := db.conn.Exec(`INSERT INTO wg_agents (name, os_arch, host, udp_port, tunnel_ip, enabled, private_key, public_key, ssh_host_key, ssh_client_key, created_at, kind, catch_all, transport, ws_path) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.Name, a.OSArch, a.Host, a.UDPPort, a.TunnelIP, a.Enabled, sealed[0], a.PublicKey, sealed[1], sealed[2], now.Unix(), a.Kind, a.CatchAll, a.Transport, a.WSPath)
	if err != nil {
		return a, err
	}
	a.ID, _ = res.LastInsertId()
	a.CreatedAt = now.UTC()
	return a, nil
}

// UpdateWGAgent changes the editable fields of an agent.
func (db *DB) UpdateWGAgent(id int64, name, host string, udpPort int, wsPath string, enabled, catchAll bool) error {
	res, err := db.conn.Exec(`UPDATE wg_agents SET name = ?, host = ?, udp_port = ?, ws_path = ?, enabled = ?, catch_all = ? WHERE id = ?`, name, host, udpPort, wsPath, enabled, catchAll, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SharedAgentInUse reports whether the port tunnel runs through an enabled shared agent.
func (db *DB) SharedAgentInUse() bool {
	if s := db.GetTunnelSettings(); !s.Enabled || s.Client != models.TunnelWGAgent {
		return false
	}
	n := 0
	_ = db.conn.QueryRow(`SELECT COUNT(*) FROM wg_agents WHERE enabled = 1 AND kind = ?`, models.AgentShared).Scan(&n)
	return n > 0
}

// SetWGAgentBuilt records a finished agent build, or an exported config of a shared agent.
func (db *DB) SetWGAgentBuilt(id int64, serverKey, version string, at time.Time) error {
	_, err := db.conn.Exec(`UPDATE wg_agents SET server_key = ?, agent_version = ?, built_at = ? WHERE id = ?`, serverKey, version, at.Unix(), id)
	return err
}

// DeleteWGAgent removes an agent (and its links to forwards).
func (db *DB) DeleteWGAgent(id int64) error {
	res, err := db.conn.Exec(`DELETE FROM wg_agents WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
