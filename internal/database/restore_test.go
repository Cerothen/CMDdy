package database

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func restoreDB(t *testing.T) *DB {
	t.Helper()
	db, err := New(filepath.Join(t.TempDir(), "cmddy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func mustExec(t *testing.T, db *DB, stmts ...string) {
	t.Helper()
	if err := execAll(context.Background(), db.conn, stmts...); err != nil {
		t.Fatal(err)
	}
}

// New tables and settings must be given to a part, or to restoreSkipped on purpose.
func TestRestorePartsCoverTheSchema(t *testing.T) {
	db := restoreDB(t)
	tables, settings := map[string]int{}, map[string]int{}
	for _, p := range append([]RestorePart{restoreSkipped}, partList()...) {
		for _, x := range p.Tables {
			tables[x]++
		}
		for _, x := range p.Settings {
			settings[x]++
		}
	}
	rows, err := db.conn.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	var have []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		have = append(have, n)
	}
	rows.Close()
	cols, err := columnsOf(context.Background(), db.conn, "main", "global_settings")
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct {
		have  []string
		parts map[string]int
	}{"table": {have, tables}, "setting": {cols, settings}} {
		for _, n := range c.have {
			if c.parts[n] != 1 {
				t.Errorf("%s %s is in %d parts, want 1", what, n, c.parts[n])
			}
		}
		for n := range c.parts {
			if !slices.Contains(c.have, n) {
				t.Errorf("%s %s does not exist", what, n)
			}
		}
	}
}

func partList() []RestorePart {
	var out []RestorePart
	for _, p := range RestoreParts {
		out = append(out, p)
	}
	return out
}

func TestMovePaths(t *testing.T) {
	for _, c := range []struct{ in, old, to, want string }{
		{"/var/lib/cmddy/custom-certs/1/cert.pem", "/var/lib/cmddy", "/var/db/cmddy", "/var/db/cmddy/custom-certs/1/cert.pem"},
		{`{"key_file":"/var/lib/cmddy/tunnel/id","x":1}`, "/var/lib/cmddy/", "/var/db/cmddy", `{"key_file":"/var/db/cmddy/tunnel/id","x":1}`},
		{"/var/lib/cmddy2/a /srv/var/lib/cmddy/b", "/var/lib/cmddy", "/x/y", "/var/lib/cmddy2/a /srv/var/lib/cmddy/b"},
		{`C:\ProgramData\cmddy\geoip\a.mmdb`, `C:\ProgramData\cmddy`, "/var/db/cmddy", "/var/db/cmddy/geoip/a.mmdb"},
		{`{"key_file":"C:\\ProgramData\\cmddy\\tunnel\\id"}`, `C:\ProgramData\cmddy`, "/var/db/cmddy", `{"key_file":"/var/db/cmddy/tunnel/id"}`},
		{"/var/lib/cmddy", "", "/x", "/var/lib/cmddy"},
	} {
		if got := movePaths(c.in, pathForms(c.old), c.to); got != c.want {
			t.Errorf("movePaths(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRestoreParts(t *testing.T) {
	src, dst := restoreDB(t), restoreDB(t)
	mustExec(t, src,
		`INSERT INTO access_lists (id, name) VALUES (1, 'Office')`,
		`INSERT INTO hosts (id, name, hostnames, access_list_id, tls_cert_file, pending) VALUES (1, 'app', 'app.example.com', 1, '/var/lib/cmddy/custom-certs/1/cert.pem', 0), (2, 'moved', 'new.example.com', NULL, '', 0)`,
		`INSERT INTO users (id, username, password_hash) VALUES (1, 'alice', 'x')`,
		`INSERT INTO notify_channels (id, name, provider) VALUES ('n', 'theirs', 'smtp')`,
		`INSERT INTO api_tokens (id, username, name, prefix, hash) VALUES (1, 'admin', 'theirs', 'p', 'h1'), (2, 'alice', 'alice', 'p', 'h2')`,
		`UPDATE global_settings SET http_port = 81, crowdsec_api_url = 'http://theirs'`)
	s := src.GetTunnelSettings()
	s.Enabled, s.Host, s.User, s.Password, s.Auth = true, "vps.example.com", "root", "pw-secret", "password"
	s.Forwards = []models.TunnelForward{{RemotePort: 443, LocalPort: 443, Protocol: "tcp"}}
	if err := src.SaveTunnelSettingsQuiet(s); err != nil {
		t.Fatal(err)
	}
	mustExec(t, dst,
		`INSERT INTO hosts (id, name, hostnames) VALUES (1, 'app', 'app.example.com'), (2, 'other', 'other.example.com')`,
		`INSERT INTO host_stats (host_id, res, ts, requests) VALUES (1, 'h', 1, 5), (2, 'h', 1, 7)`,
		`INSERT INTO bans (ip, host_id, created_at) VALUES ('192.0.2.1', 0, CURRENT_TIMESTAMP), ('192.0.2.2', 2, CURRENT_TIMESTAMP)`,
		`INSERT INTO users (id, username, password_hash) VALUES (1, 'bob', 'x')`,
		`INSERT INTO client_cas (id, name, cert_pem, key_sealed, fingerprint, not_before, not_after, active) VALUES (1, 'ca', '', '', '', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1)`,
		`INSERT INTO client_certs (id, ca_id, serial, common_name, user_id, fingerprint, cert_pem, not_before, not_after) VALUES (1, 1, 's', 'bob', 1, '', '', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		`INSERT INTO sessions (id, user_id, username, role, expires_at) VALUES ('a', 0, 'admin', 'admin', '2099-01-01'), ('b', 1, 'bob', 'admin', '2099-01-01')`,
		`INSERT INTO api_tokens (id, username, name, prefix, hash) VALUES (1, 'admin', 'ours', 'p', 'h3'), (2, 'bob', 'bob', 'p', 'h4')`,
		`INSERT INTO notify_channels (id, name, provider) VALUES ('m', 'ours', 'smtp')`,
		`UPDATE global_settings SET http_port = 10080`)

	if err := src.PauseSync(); err != nil {
		t.Fatal(err)
	}
	if err := src.MoveTunnelPorts(80, 443, 10080, 10443); err != nil {
		t.Fatal(err)
	}
	opt := RestoreOptions{Parts: []string{PartHosts, PartTunnels, PartUsers}, KeepAccount: "admin"}
	if err := src.PrepareRestore(dst, opt, "/var/lib/cmddy", "/var/db/cmddy"); err != nil {
		t.Fatal(err)
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dst.RestoreParts(src.Path(), opt); err != nil {
		t.Fatal(err)
	}

	hosts, err := dst.ListHosts()
	if err != nil || len(hosts) != 2 {
		t.Fatalf("hosts: %+v %v", hosts, err)
	}
	for _, h := range hosts {
		if !h.Pending {
			t.Errorf("host %s is not pending", h.Name)
		}
		if h.ID == 1 && (h.AccessListID == nil || h.TLSCertFile != "/var/db/cmddy/custom-certs/1/cert.pem") {
			t.Errorf("host 1: access list %v, certificate %q", h.AccessListID, h.TLSCertFile)
		}
	}
	got := dst.GetTunnelSettings()
	if got.Password != "pw-secret" || got.Enabled || len(got.Forwards) != 1 || got.Forwards[0].LocalPort != 10443 {
		t.Errorf("tunnel: %+v", got)
	}
	for q, want := range map[string]int{
		// Host 1 is the same host in both, host 2 is not.
		`SELECT COUNT(*) FROM host_stats WHERE host_id = 1`:                              1,
		`SELECT COUNT(*) FROM host_stats WHERE host_id = 2`:                              0,
		`SELECT COUNT(*) FROM bans`:                                                      1,
		`SELECT COUNT(*) FROM users WHERE username = 'alice'`:                            1,
		`SELECT COUNT(*) FROM users`:                                                     1,
		`SELECT COUNT(*) FROM sessions`:                                                  1,
		`SELECT COUNT(*) FROM api_tokens WHERE name IN ('ours', 'alice')`:                2,
		`SELECT COUNT(*) FROM api_tokens`:                                                2,
		`SELECT COUNT(*) FROM client_certs WHERE user_id IS NULL AND revoked_at <> ''`:   1,
		`SELECT COUNT(*) FROM notify_channels WHERE name = 'ours'`:                       1,
		`SELECT COUNT(*) FROM global_settings WHERE http_port = 10080`:                   1,
		`SELECT COUNT(*) FROM global_settings WHERE crowdsec_api_url = ''`:               1,
		`SELECT COUNT(*) FROM sqlite_master WHERE name = 'trg_client_certs_user_delete'`: 1,
	} {
		if n := count(t, dst, q); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}
}
