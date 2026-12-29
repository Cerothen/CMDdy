package database

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// legacySchema is a database as CMDdy created it before schema versioning: no
// user_version, fewer columns, no foreign keys on host links.
var legacySchema = []string{
	`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'viewer', created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, username TEXT NOT NULL, role TEXT NOT NULL,
		expires_at DATETIME NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE user_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, tag TEXT NOT NULL,
		permission TEXT NOT NULL DEFAULT 'view', FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)`,
	`CREATE TABLE forward_auth_providers (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL,
		auth_path TEXT NOT NULL DEFAULT '/api/verify', trust_headers TEXT NOT NULL DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE basic_auth_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
		source_type TEXT NOT NULL DEFAULT 'inline', file_name TEXT NOT NULL DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE hosts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		hostnames TEXT NOT NULL DEFAULT '',
		type TEXT NOT NULL DEFAULT 'reverse_proxy',
		enabled INTEGER NOT NULL DEFAULT 1,
		port_80 INTEGER NOT NULL DEFAULT 1,
		port_443 INTEGER NOT NULL DEFAULT 1,
		custom_ports TEXT NOT NULL DEFAULT '',
		dest_scheme TEXT NOT NULL DEFAULT 'http',
		dest_host TEXT NOT NULL DEFAULT '',
		dest_port TEXT NOT NULL DEFAULT '',
		strip_prefix TEXT NOT NULL DEFAULT '',
		prepend_prefix TEXT NOT NULL DEFAULT '',
		websocket INTEGER NOT NULL DEFAULT 0,
		root_dir TEXT NOT NULL DEFAULT '',
		browse_enabled INTEGER NOT NULL DEFAULT 0,
		custom_config TEXT NOT NULL DEFAULT '',
		tls_mode TEXT NOT NULL DEFAULT '',
		forward_auth_id INTEGER,
		auth_bypass_paths TEXT NOT NULL DEFAULT '',
		geoip_mode TEXT NOT NULL DEFAULT '',
		geoip_countries TEXT NOT NULL DEFAULT '',
		sort_order INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`,
	`ALTER TABLE hosts ADD COLUMN basic_auth_group_id INTEGER`,
	`CREATE TABLE routes (id INTEGER PRIMARY KEY AUTOINCREMENT, host_id INTEGER NOT NULL, path_matcher TEXT NOT NULL DEFAULT '',
		type TEXT NOT NULL DEFAULT 'reverse_proxy', dest_scheme TEXT NOT NULL DEFAULT 'http', dest_host TEXT NOT NULL DEFAULT '',
		dest_port TEXT NOT NULL DEFAULT '', strip_prefix TEXT NOT NULL DEFAULT '', prepend_prefix TEXT NOT NULL DEFAULT '',
		websocket INTEGER NOT NULL DEFAULT 0, root_dir TEXT NOT NULL DEFAULT '', browse_enabled INTEGER NOT NULL DEFAULT 0,
		custom_config TEXT NOT NULL DEFAULT '', forward_auth_id INTEGER, auth_bypass_paths TEXT NOT NULL DEFAULT '',
		sort_order INTEGER NOT NULL DEFAULT 0, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE)`,
	`CREATE TABLE custom_blocks (id INTEGER PRIMARY KEY AUTOINCREMENT, host_id INTEGER NOT NULL, route_id INTEGER,
		anchor_ref TEXT NOT NULL, line_index INTEGER NOT NULL DEFAULT 0, content TEXT NOT NULL DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE)`,
	`CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT NOT NULL DEFAULT 'system',
		action TEXT NOT NULL, details TEXT NOT NULL DEFAULT '', created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,

	// Data, including rows left behind by deletes that older versions did not clean up.
	`INSERT INTO users (id, username, password_hash, role) VALUES (1, 'alice', 'x', 'admin'), (2, 'bob', 'x', 'viewer')`,
	`INSERT INTO sessions (id, user_id, username, role, expires_at) VALUES
		('s-alice', 1, 'alice', 'admin', '2099-01-01'), ('s-gone', 7, 'gone', 'admin', '2099-01-01'), ('s-config', 0, 'root', 'admin', '2099-01-01')`,
	`INSERT INTO user_permissions (user_id, tag) VALUES (2, 'web'), (9, 'orphan')`,
	`INSERT INTO forward_auth_providers (id, name, url) VALUES (1, 'authelia', 'http://auth:9091')`,
	`INSERT INTO basic_auth_groups (id, name) VALUES (1, 'team')`,
	`INSERT INTO hosts (id, name, hostnames, forward_auth_id, basic_auth_group_id, dest_host) VALUES
		(1, 'linked', 'a.example.com', 1, 1, 'app'),
		(2, 'dangling', 'b.example.com', 99, 42, 'app'),
		(3, 'zero', 'c.example.com', 0, NULL, 'app')`,
	`INSERT INTO routes (id, host_id, path_matcher, dest_host) VALUES (1, 1, '/api/*', 'api'), (2, 50, '/x', 'gone')`,
	`INSERT INTO custom_blocks (id, host_id, route_id, anchor_ref, content) VALUES
		(1, 1, NULL, 'host', 'header X-Host 1'), (2, 1, 1, 'route', 'header X-Route 1'),
		(3, 1, 77, 'route', 'orphan route'), (4, 50, NULL, 'host', 'orphan host')`,
	`INSERT INTO audit_logs (username, action, created_at) VALUES ('alice', 'old', '2020-01-01 00:00:00'), ('alice', 'new', CURRENT_TIMESTAMP)`,
}

func writeLegacyDB(t *testing.T, path string) {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	for _, s := range legacySchema {
		if _, err := raw.Exec(s); err != nil {
			t.Fatalf("%v\n%s", err, s)
		}
	}
}

func count(t *testing.T, db *DB, q string, args ...interface{}) int {
	t.Helper()
	var n int
	if err := db.conn.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func fkViolations(t *testing.T, db *DB) int {
	t.Helper()
	rows, err := db.conn.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
	}
	return n
}

func tableSQL(t *testing.T, db *DB, name string) string {
	t.Helper()
	var s string
	if err := db.conn.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSchemaFreshDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if v := db.SchemaVersion(); v != SchemaVersion {
		t.Errorf("version %d, want %d", v, SchemaVersion)
	}
	if b := SchemaBackups(path); len(b) != 0 {
		t.Errorf("a new database needs no backup: %v", b)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name IN ('trg_users_rename','trg_users_delete')`); n != 2 {
		t.Errorf("%d user triggers, want 2", n)
	}
	for _, idx := range []string{"idx_routes_host", "idx_sessions_user", "idx_audit_logs_created", "idx_hosts_access_list", "idx_custom_blocks_route"} {
		if count(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx) != 1 {
			t.Errorf("index %s missing", idx)
		}
	}
	hosts := tableSQL(t, db, "hosts")
	for _, ref := range []string{"REFERENCES forward_auth_providers(id) ON DELETE SET NULL", "REFERENCES basic_auth_groups(id) ON DELETE SET NULL", "REFERENCES access_lists(id) ON DELETE SET NULL"} {
		if strings.Count(hosts, ref) != 1 {
			t.Errorf("hosts schema lacks %q:\n%s", ref, hosts)
		}
	}
	if !strings.Contains(tableSQL(t, db, "custom_blocks"), "REFERENCES routes(id) ON DELETE CASCADE") {
		t.Error("custom_blocks.route_id has no foreign key")
	}
	if n := fkViolations(t, db); n != 0 {
		t.Errorf("%d foreign key violations", n)
	}
}

func TestSchemaUpgradeLegacyDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	writeLegacyDB(t, path)

	db, err := New(path)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if v := db.SchemaVersion(); v != SchemaVersion {
		t.Errorf("version %d, want %d", v, SchemaVersion)
	}

	// The backup is the database exactly as it was before the upgrade.
	baks := SchemaBackups(path)
	if len(baks) != 1 || !strings.Contains(baks[0], fmt.Sprintf(".pre-v%d-", SchemaVersion)) {
		t.Fatalf("backups %v", baks)
	}
	// Windows has no Unix file modes.
	if st, err := os.Stat(baks[0]); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Errorf("backup mode: %v %v", st.Mode(), err)
	}
	bak, err := sql.Open("sqlite", baks[0])
	if err != nil {
		t.Fatal(err)
	}
	var bv, bh, bcb int
	_ = bak.QueryRow(`PRAGMA user_version`).Scan(&bv)
	_ = bak.QueryRow(`SELECT COUNT(*) FROM hosts`).Scan(&bh)
	_ = bak.QueryRow(`SELECT COUNT(*) FROM custom_blocks`).Scan(&bcb)
	var hasPending int
	_ = bak.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('hosts') WHERE name='pending'`).Scan(&hasPending)
	bak.Close()
	if bv != 0 || bh != 3 || bcb != 4 || hasPending != 0 {
		t.Errorf("backup is not the old database: version=%d hosts=%d blocks=%d pending-col=%d", bv, bh, bcb, hasPending)
	}

	// Data kept, valid links kept, orphans removed or unlinked.
	h1, err := db.GetHost(1)
	if err != nil {
		t.Fatal(err)
	}
	if h1.Name != "linked" || h1.DestHost != "app" || h1.ForwardAuthID == nil || *h1.ForwardAuthID != 1 || h1.BasicAuthGroupID == nil || *h1.BasicAuthGroupID != 1 {
		t.Errorf("linked host changed: %+v", h1)
	}
	h2, _ := db.GetHost(2)
	if h2.ForwardAuthID != nil || h2.BasicAuthGroupID != nil || !h2.Pending {
		t.Errorf("dangling links not cleared: fa=%v ba=%v pending=%v", h2.ForwardAuthID, h2.BasicAuthGroupID, h2.Pending)
	}
	h3, _ := db.GetHost(3)
	if h3.ForwardAuthID != nil {
		t.Errorf("link 0 not cleared: %v", *h3.ForwardAuthID)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM hosts`:                              3,
		`SELECT COUNT(*) FROM routes`:                             1,
		`SELECT COUNT(*) FROM routes WHERE path_matcher='/api/*'`: 1,
		`SELECT COUNT(*) FROM custom_blocks`:                      2,
		`SELECT COUNT(*) FROM custom_blocks WHERE id IN (1,2)`:    2,
		`SELECT COUNT(*) FROM sessions`:                           2,
		`SELECT COUNT(*) FROM sessions WHERE id='s-gone'`:         0,
		`SELECT COUNT(*) FROM sessions WHERE id='s-config'`:       1,
		`SELECT COUNT(*) FROM user_permissions`:                   1,
		`SELECT COUNT(*) FROM users`:                              2,
		`SELECT COUNT(*) FROM audit_logs`:                         2,
	} {
		if n := count(t, db, q); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}
	if n := fkViolations(t, db); n != 0 {
		t.Errorf("%d foreign key violations", n)
	}

	// Foreign keys are enforced now.
	if _, err := db.conn.Exec(`DELETE FROM basic_auth_groups WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if h, _ := db.GetHost(1); h.BasicAuthGroupID != nil {
		t.Error("deleting a basic auth group did not unlink it from the host")
	}
	if err := db.DeleteForwardAuth(1); err != nil {
		t.Fatal(err)
	}
	if h, _ := db.GetHost(1); h.ForwardAuthID != nil {
		t.Error("deleting a forward auth provider did not unlink it")
	}
	if err := db.DeleteRoute(1); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM custom_blocks WHERE id = 2`); n != 0 {
		t.Error("deleting a route kept its custom blocks")
	}
	missing := int64(12345)
	h1, _ = db.GetHost(1)
	h1.AccessListID = &missing
	if err := db.UpdateHost(h1); err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Errorf("link to a missing access list: %v", err)
	}
	zero := int64(0)
	h1.AccessListID = &zero
	if err := db.UpdateHost(h1); err != nil {
		t.Errorf("link 0 means none: %v", err)
	}
	if h, _ := db.GetHost(1); h.AccessListID != nil {
		t.Errorf("link 0 stored as %v", *h.AccessListID)
	}
	al, err := db.CreateAccessList(&models.AccessList{Name: "office", DefaultAction: "deny", DenyAction: "403"})
	if err != nil {
		t.Fatal(err)
	}
	h1.AccessListID = &al
	if err := db.UpdateHost(h1); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteHost(1); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM custom_blocks WHERE host_id = 1`); n != 0 {
		t.Error("deleting a host kept its custom blocks")
	}
	db.Close()

	// Opening again changes nothing and makes no new backup.
	db, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if v := db.SchemaVersion(); v != SchemaVersion {
		t.Errorf("version after reopen %d", v)
	}
	if b := SchemaBackups(path); len(b) != 1 {
		t.Errorf("reopen made a backup: %v", b)
	}
	if n := strings.Count(tableSQL(t, db, "hosts"), "REFERENCES access_lists"); n != 1 {
		t.Errorf("hosts has %d access list foreign keys", n)
	}
	// v17: Caddy's memory limit is a supervision setting, blank by default.
	if gs, err := db.GetGlobalSettings(); err != nil || gs.CaddyMemLimit != "" {
		t.Errorf("caddy_mem_limit after upgrade: %+v %v", gs, err)
	}
	// v18: channels carry the system alert thresholds.
	if _, err := db.ListNotifyChannels(); err != nil {
		t.Errorf("notify channels after upgrade: %v", err)
	}
}

// An upgrade that stopped part way resumes from the stored version.
func TestSchemaResumesPartialUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "partial.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TRIGGER trg_users_rename`, `DROP TRIGGER trg_users_delete`, `PRAGMA user_version = 2`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	db, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if v := db.SchemaVersion(); v != SchemaVersion {
		t.Errorf("version %d", v)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'trg_users_%'`); n != 2 {
		t.Errorf("%d triggers after resume", n)
	}
	if len(SchemaBackups(path)) != 1 {
		t.Error("no backup before resuming the upgrade")
	}
	if n := strings.Count(tableSQL(t, db, "hosts"), "FOREIGN KEY"); n != 3 {
		t.Errorf("hosts has %d foreign keys, want 3 (not added twice)", n)
	}
}

// A database used by a newer CMDdy (after a downgrade) still opens.
func TestSchemaNewerVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "newer.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = New(path)
	if err != nil {
		t.Fatalf("newer schema: %v", err)
	}
	defer db.Close()
	if v := db.SchemaVersion(); v != 99 {
		t.Errorf("version changed to %d", v)
	}
	if b := SchemaBackups(path); len(b) != 0 {
		t.Errorf("unexpected backup %v", b)
	}
}

func TestSchemaFailedMigrationRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fail.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.conn.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	saved := migrations
	defer func() { migrations = saved }()
	migrations = append(append([]migration(nil), saved[:2]...), migration{3, "broken", func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE half_done (id INTEGER)`); err != nil {
			return err
		}
		return fmt.Errorf("boom")
	}, false})
	if err := db.upgradeSchema(1, true); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
	if v := db.SchemaVersion(); v != 2 {
		t.Errorf("version %d, want 2 (the last migration that worked)", v)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE name='half_done'`); n != 0 {
		t.Error("the failed migration was not rolled back")
	}
}

func TestUserRenameAndDeleteCascade(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := db.CreateUser("Alice", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveUserTOTP(&UserTOTP{Username: "Alice", Secret: "S", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	handle, err := db.PasskeyHandle("Alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddPasskey(&Passkey{Username: "Alice", Name: "key", RPID: "example.com", CredID: []byte("cred"), Credential: "{}"}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAPIToken(&APIToken{Username: "Alice", Name: "ci", Prefix: "cmd_", Hash: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession(&models.Session{ID: "sess", UserID: id, Username: "Alice", Role: "admin", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// The config.yaml admin (no users row) keeps its own rows.
	if err := db.CreateAPIToken(&APIToken{Username: "root", Name: "cfg", Prefix: "cmd_", Hash: "h2"}); err != nil {
		t.Fatal(err)
	}

	// A change of case only keeps everything.
	if err := db.UpdateUser(id, "alice", "", "admin"); err != nil {
		t.Fatal(err)
	}
	if tt, _ := db.GetUserTOTP("alice"); tt == nil || tt.Secret != "S" {
		t.Fatalf("case-only rename lost two-factor: %+v", tt)
	}

	if err := db.UpdateUser(id, "carol", "", "admin"); err != nil {
		t.Fatal(err)
	}
	if tt, _ := db.GetUserTOTP("carol"); tt == nil || tt.Secret != "S" || !tt.Enabled {
		t.Errorf("two-factor did not follow the rename: %+v", tt)
	}
	if pk, _ := db.ListPasskeys("carol"); len(pk) != 1 {
		t.Errorf("passkeys after rename: %d", len(pk))
	}
	if h, _ := db.PasskeyHandle("carol"); string(h) != string(handle) {
		t.Error("passkey user handle did not follow the rename")
	}
	if tk, _ := db.ListAPITokens("carol"); len(tk) != 1 {
		t.Errorf("tokens after rename: %d", len(tk))
	}
	if s, _ := db.GetSession("sess"); s == nil || s.Username != "carol" {
		t.Errorf("session after rename: %+v", s)
	}

	// A new user with the old name inherits nothing.
	if _, err := db.CreateUser("alice", "hash", "viewer"); err != nil {
		t.Fatal(err)
	}
	if tt, _ := db.GetUserTOTP("alice"); tt != nil {
		t.Error("new user inherited the two-factor secret")
	}
	if tk, _ := db.ListAPITokens("Alice"); len(tk) != 0 {
		t.Error("new user inherited API tokens")
	}
	if pk, _ := db.ListPasskeys("Alice"); len(pk) != 0 {
		t.Error("new user inherited passkeys")
	}

	if err := db.DeleteUser(id); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM user_totp`:                         0,
		`SELECT COUNT(*) FROM passkeys`:                          0,
		`SELECT COUNT(*) FROM passkey_users`:                     0,
		`SELECT COUNT(*) FROM api_tokens WHERE username='carol'`: 0,
		`SELECT COUNT(*) FROM api_tokens WHERE username='root'`:  1,
		`SELECT COUNT(*) FROM sessions`:                          0,
	} {
		if n := count(t, db, q); n != want {
			t.Errorf("after delete %s = %d, want %d", q, n, want)
		}
	}
}

func TestSchemaBackupPruning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "p.db")
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 7; i++ {
		p := fmt.Sprintf("%s.pre-v%d-x%d.bak", path, i, i)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := base.Add(time.Duration(i) * time.Minute)
		_ = os.Chtimes(p, ts, ts)
	}
	pruneBackups(path, BackupsKept)
	left := SchemaBackups(path)
	if len(left) != BackupsKept || !strings.HasSuffix(left[0], "x6.bak") || !strings.HasSuffix(left[4], "x2.bak") {
		t.Errorf("kept %v", left)
	}
}

func TestRestoreConfigUnlinksMissingRecords(t *testing.T) {
	dir := t.TempDir()
	db, err := New(filepath.Join(dir, "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	hid, err := db.CreateHost(&models.Host{Name: "h", Hostnames: "h.example.com", Type: "reverse_proxy"})
	if err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "snap.db")
	if err := db.SnapshotConfig(snap); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", snap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE hosts SET access_list_id = 777 WHERE id = ?`, hid); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	if err := db.RestoreConfig(snap); err != nil {
		t.Fatal(err)
	}
	if h, _ := db.GetHost(hid); h == nil || h.AccessListID != nil {
		t.Errorf("restored host keeps a missing access list: %+v", h)
	}
	if n := fkViolations(t, db); n != 0 {
		t.Errorf("%d foreign key violations after restore", n)
	}
}

func TestPruneAuditLogs(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.conn.Exec(`INSERT INTO audit_logs (username, action, created_at) VALUES ('a', 'old', '2020-01-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAuditLog(&models.AuditLog{Username: "a", Action: "new"}); err != nil {
		t.Fatal(err)
	}
	n, err := db.PruneAuditLogs(time.Now().Add(-AuditRetention))
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if _, total, _ := db.ListAuditLogs(0, 10); total != 1 {
		t.Errorf("%d entries left", total)
	}
}

// Migration 5 fits saved health checks to the types each host kind allows.
func TestSchemaHealthModes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(h models.Host) int64 {
		h.Enabled = true
		id, err := db.CreateHost(&h)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	web := mk(models.Host{Name: "web", Hostnames: "a.example.com", Type: "reverse_proxy", DestHost: "10.0.0.1", Health: models.HostHealth{Mode: "http"}})
	keep := mk(models.Host{Name: "keep", Hostnames: "b.example.com", Type: "reverse_proxy", DestHost: "10.0.0.2", Health: models.HostHealth{Mode: "http", Target: "/ok"}})
	l4tcp := mk(models.Host{Name: "pg", Type: "l4", L4Protocol: "tcp", DestHost: "10.0.0.3", Health: models.HostHealth{Mode: "http"}})
	l4udp := mk(models.Host{Name: "dns", Type: "l4", L4Protocol: "udp", DestHost: "10.0.0.4", Health: models.HostHealth{Mode: "ping"}})
	rt, err := db.CreateRoute(&models.Route{HostID: web, PathMatcher: "/api/*", Type: "reverse_proxy", DestHost: "10.0.0.5", Health: models.HostHealth{Mode: "http"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`UPDATE global_settings SET health_settings = ? WHERE id = 1`, `{"mode":"http","http_path":"healthz"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`PRAGMA user_version = 4`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	get := func(id int64) models.HostHealth {
		h, err := db.GetHost(id)
		if err != nil {
			t.Fatal(err)
		}
		return h.Health
	}
	if hh := get(web); hh.Mode != "http" || hh.Target != "/healthz" {
		t.Errorf("web: %+v", hh)
	}
	if hh := get(keep); hh.Target != "/ok" {
		t.Errorf("keep: %+v", hh)
	}
	if hh := get(l4tcp); hh.Mode != "tcp" {
		t.Errorf("l4 tcp: %+v", hh)
	}
	if hh := get(l4udp); hh.Mode != "" {
		t.Errorf("l4 udp: %+v", hh)
	}
	r, err := db.GetRoute(rt)
	if err != nil || r.Health.Target != "/healthz" {
		t.Errorf("route: %+v %v", r, err)
	}
	if gs := db.GetHealthSettings(); gs.Mode != models.HealthTCP {
		t.Errorf("global mode %q", gs.Mode)
	}
}

// v6: a host's sign-in bypass paths become "inherit" routes without sign-in, ahead of its routes.
func TestSchemaBypassPathsToInheritRoutes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	fa, err := db.CreateForwardAuth(&models.ForwardAuthProvider{Name: "auth", URL: "http://auth:9091"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.CreateHost(&models.Host{Name: "app", Hostnames: "app.example.com", Type: "reverse_proxy", Enabled: true,
		DestHost: "10.0.0.1", ForwardAuthID: &fa, AuthBypassPaths: "/api/*\n/health", LANOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateRoute(&models.Route{HostID: id, PathMatcher: "/old/*", Type: "reverse_proxy", DestHost: "10.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`PRAGMA user_version = 5`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h, _ := db.GetHost(id)
	if h.AuthBypassPaths != "" || h.ForwardAuthID == nil || !h.Pending {
		t.Fatalf("host after migration: bypass=%q fa=%v pending=%v", h.AuthBypassPaths, h.ForwardAuthID, h.Pending)
	}
	rs, err := db.ListRoutesByHost(id)
	if err != nil || len(rs) != 3 {
		t.Fatalf("routes %+v %v", rs, err)
	}
	for i, want := range []string{"/api/*", "/health"} {
		r := rs[i]
		if r.PathMatcher != want || r.Type != models.RouteTypeInherit || !r.AccessOverride || r.Access.ForwardAuthID != nil || !r.Access.LANOnly {
			t.Errorf("route %d: %+v", i, r)
		}
	}
	if rs[2].PathMatcher != "/old/*" {
		t.Errorf("existing route not kept last: %+v", rs[2])
	}
}

// TestErrorPagesMigration: a v6 database without the error_pages table gets it (with a
// backup first), and pages round-trip and mark every host pending.
func TestErrorPagesMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cc.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.CreateHost(&models.Host{Name: "app", Hostnames: "app.example.com", Type: "reverse_proxy", Enabled: true, DestHost: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TABLE error_pages`, `UPDATE hosts SET pending = 0`, `PRAGMA user_version = 6`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if baks, _ := filepath.Glob(fmt.Sprintf("%s.pre-v%d-*.bak", path, SchemaVersion)); len(baks) != 1 {
		t.Errorf("backups %v", baks)
	}
	if err := db.SaveErrorPages([]models.ErrorPage{{Code: "403", Mode: "page", Title: "No"}}); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetErrorPages()
	if err != nil || got["403"].Title != "No" || got["403"].Mode != "page" {
		t.Fatalf("pages %+v %v", got, err)
	}
	if h, _ := db.GetHost(id); !h.Pending {
		t.Error("host not marked pending")
	}
	if err := db.SaveErrorPages([]models.ErrorPage{{Code: "418", Mode: "page"}}); err == nil {
		t.Error("unknown code accepted")
	}
}

// v9: an error_pages table made by v7 (no 5xx codes) is rebuilt with its rows kept.
func TestErrorPages5xxMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ep5.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TABLE error_pages`,
		`CREATE TABLE error_pages (code TEXT PRIMARY KEY CHECK (code IN ('unknown', '401', '403', '404', '429')),
			mode TEXT NOT NULL DEFAULT 'default', title TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '',
			html TEXT NOT NULL DEFAULT '', redirect_url TEXT NOT NULL DEFAULT '')`,
		`INSERT INTO error_pages (code, mode, title) VALUES ('403', 'page', 'Kept')`,
		`PRAGMA user_version = 8`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SaveErrorPages([]models.ErrorPage{{Code: "502", Mode: "page"}}); err != nil {
		t.Fatalf("5xx page after upgrade: %v", err)
	}
	got, _ := db.GetErrorPages()
	if got["403"].Title != "Kept" || got["502"].Mode != "page" {
		t.Errorf("pages %+v", got)
	}
}

// v11: a v10 database gets the error page file path and storage setting, with its pages kept.
func TestErrorPagesOnDiskMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ep11.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveErrorPages([]models.ErrorPage{{Code: "403", Mode: "html", HTML: "<p>kept</p>"}}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TABLE error_page_settings`, `ALTER TABLE error_pages DROP COLUMN path`, `PRAGMA user_version = 10`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if baks, _ := filepath.Glob(fmt.Sprintf("%s.pre-v%d-*.bak", path, SchemaVersion)); len(baks) != 1 {
		t.Errorf("backups %v", baks)
	}
	if s := db.GetErrorPageStorage(); s != models.ErrorPageStorageCaddyfile {
		t.Errorf("storage %q", s)
	}
	if err := db.SaveErrorPagesStorage(models.ErrorPageStorageDisk, []models.ErrorPage{{Code: "404", Mode: "html", Path: "/srv/404.html"}}); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetErrorPages()
	if got["403"].HTML != "<p>kept</p>" || got["404"].Path != "/srv/404.html" || db.GetErrorPageStorage() != models.ErrorPageStorageDisk {
		t.Errorf("pages %+v storage %q", got, db.GetErrorPageStorage())
	}
	if _, err := db.conn.Exec(`UPDATE error_page_settings SET storage = 'cloud'`); err == nil {
		t.Error("unknown storage accepted")
	}
}

// v12: a v11 database gets the Local DNS tables; servers keep sealed credentials and
// deleting a host or server cleans up the filter list and ledger.
func TestLocalDNSMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ld12.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TABLE localdns_records`, `DROP TABLE localdns_server_hosts`, `DROP TABLE localdns_server_wildcards`, `DROP TABLE localdns_servers`, `DROP TABLE localdns_settings`, `PRAGMA user_version = 11`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := db.LocalDNSSettings()
	if err != nil || st.IPMode != models.LocalDNSIPAuto {
		t.Fatalf("defaults %+v %v", st, err)
	}
	hid, err := db.CreateHost(&models.Host{Name: "app", Hostnames: "app.lan", Type: "reverse_proxy", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	s, err := db.SaveLocalDNSServer(models.LocalDNSServer{Name: "PH", Provider: "pihole", Enabled: true, URL: "http://ph", Config: map[string]string{"password": "hunter2"},
		HostMode: models.LocalDNSInclude, HostIDs: []int64{hid, 999999}, Wildcards: []string{"*.b.lan", "*.a.lan", "*.a.lan"}, IntervalSeconds: 600})
	if err != nil || s.Config["password"] != "hunter2" || s.HostMode != models.LocalDNSInclude || s.IntervalSeconds != 600 || len(s.HostIDs) != 1 || s.HostIDs[0] != hid {
		t.Fatalf("%+v %v", s, err)
	}
	var raw string
	_ = db.conn.QueryRow(`SELECT config FROM localdns_servers WHERE id = ?`, s.ID).Scan(&raw)
	if strings.Contains(raw, "hunter2") {
		t.Error("credentials stored in plain text")
	}
	if list, _ := db.ListLocalDNSServers(); len(list) != 1 || strings.Join(list[0].Wildcards, " ") != "*.a.lan *.b.lan" {
		t.Errorf("wildcards %+v", list)
	}
	if err := db.DeleteLocalDNSServerWildcard(s.ID, "*.a.lan"); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetLocalDNSServer(s.ID); strings.Join(got.Wildcards, " ") != "*.b.lan" {
		t.Errorf("unpicked %v", got.Wildcards)
	}
	if err := db.PutLocalDNSRecord(models.LocalDNSRecord{ServerID: s.ID, Hostname: "app.lan", Type: "A", Value: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if recs, _ := db.LocalDNSRecords(""); len(recs) != 1 || recs[0].Server != "PH" {
		t.Fatalf("records %+v", recs)
	}
	if err := db.DeleteHost(hid); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetLocalDNSServer(s.ID); len(got.HostIDs) != 0 {
		t.Errorf("filter kept a deleted host: %v", got.HostIDs)
	}
	if err := db.DeleteLocalDNSServer(s.ID); err != nil {
		t.Fatal(err)
	}
	if recs, _ := db.LocalDNSRecords(""); len(recs) != 0 {
		t.Errorf("ledger kept rows of a deleted server: %+v", recs)
	}
}

// v14: host selection and the schedule move from the shared settings onto every server.
func TestLocalDNSPerServerMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ld14.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	hid, err := db.CreateHost(&models.Host{Name: "app", Hostnames: "app.lan", Type: "reverse_proxy", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// Rebuild the v13 layout with a server and global include list.
	for _, q := range []string{
		`DROP TABLE localdns_server_hosts`,
		`ALTER TABLE localdns_servers DROP COLUMN host_mode`,
		`ALTER TABLE localdns_servers DROP COLUMN interval_seconds`,
		`ALTER TABLE localdns_servers DROP COLUMN sync_on_apply`,
		`ALTER TABLE localdns_settings ADD COLUMN host_mode TEXT NOT NULL DEFAULT 'exclude'`,
		`ALTER TABLE localdns_settings ADD COLUMN interval_seconds INTEGER NOT NULL DEFAULT 900`,
		`ALTER TABLE localdns_settings ADD COLUMN sync_on_apply INTEGER NOT NULL DEFAULT 1`,
		`CREATE TABLE localdns_host_filter (host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE)`,
		`UPDATE localdns_settings SET host_mode = 'include', interval_seconds = 300, sync_on_apply = 0`,
		`INSERT INTO localdns_servers (id, name, provider) VALUES ('ld1', 'AG', 'adguard')`,
		`PRAGMA user_version = 13`,
	} {
		if _, err := db.conn.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	if _, err := db.conn.Exec(`INSERT INTO localdns_host_filter (host_id) VALUES (?)`, hid); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := db.GetLocalDNSServer("ld1")
	if err != nil || s.HostMode != models.LocalDNSInclude || s.IntervalSeconds != 300 || s.SyncOnApply || len(s.HostIDs) != 1 || s.HostIDs[0] != hid {
		t.Fatalf("server %+v %v", s, err)
	}
	var n int
	_ = db.conn.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'localdns_host_filter'`).Scan(&n)
	if n != 0 {
		t.Error("old host filter table kept")
	}
	if _, err := db.LocalDNSSettings(); err != nil {
		t.Fatal(err)
	}
}

// v13: a v12 database gets the Dynamic DNS tables with the seeded IP lookups; updater
// credentials are sealed and deleting a Certificates DNS provider unlinks its updaters.
func TestDDNSMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dd13.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TABLE ddns_records`, `DROP TABLE ddns_updaters`, `DROP TABLE ddns_lookups`, `DROP TABLE ddns_ip_history`, `DROP TABLE ddns_settings`, `PRAGMA user_version = 12`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := db.DDNSSettings()
	if err != nil || st.IntervalSeconds != models.DefaultDDNSInterval || st.DriftHours != models.DefaultDDNSDrift || st.HistoryDays != models.DefaultDDNSHistory {
		t.Fatalf("settings %+v %v", st, err)
	}
	lookups, _ := db.ListDDNSLookups()
	if len(lookups) < 5 || lookups[0].Kind != models.DDNSLookupTunnel || lookups[0].Family != 4 || !lookups[0].Enabled {
		t.Fatalf("seeded lookups %+v", lookups)
	}
	pid, err := db.CreateDNSProviderConfig(&models.DNSProviderConfig{Name: "CF", Provider: "cloudflare", Credentials: `{"api_token":"t"}`})
	if err != nil {
		t.Fatal(err)
	}
	u, err := db.SaveDDNSUpdater(models.DDNSUpdater{Name: "Home", Enabled: true, Method: models.DDNSMethodLibdns, DNSProviderID: pid,
		Zone: "example.com", TTL: 300, LookupID: lookups[1].ID, Config: map[string]string{"secret": "hunter2"},
		Records: []models.DDNSRecord{{Name: "home.example.com", Type: "A"}, {Name: "home.example.com", Type: "AAAA"}}})
	if err != nil || len(u.Records) != 2 || u.DNSProviderID != pid || u.LookupID != lookups[1].ID {
		t.Fatalf("%+v %v", u, err)
	}
	var raw string
	_ = db.conn.QueryRow(`SELECT config FROM ddns_updaters WHERE id = ?`, u.ID).Scan(&raw)
	if strings.Contains(raw, "hunter2") {
		t.Error("credentials stored in plain text")
	}
	if err := db.DeleteDNSProviderConfig(pid); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteDDNSLookup(lookups[1].ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetDDNSUpdater(u.ID); got.DNSProviderID != 0 || got.LookupID != "" {
		t.Errorf("links kept: %+v", got)
	}
	if err := db.AddDDNSIPChange(models.DDNSIPChange{Family: 4, New: "203.0.113.1"}); err != nil {
		t.Fatal(err)
	}
	if db.CurrentDDNSIP(4) != "203.0.113.1" || db.CurrentDDNSIP(6) != "" {
		t.Error("current IP")
	}
	_ = db.PruneDDNSIPHistory(time.Now().Add(time.Hour))
	if db.CurrentDDNSIP(4) != "203.0.113.1" {
		t.Error("pruning dropped the current IP")
	}
	if err := db.DeleteDDNSUpdater(u.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.conn.QueryRow(`SELECT COUNT(*) FROM ddns_records`).Scan(&n)
	if n != 0 {
		t.Errorf("%d records left", n)
	}
}

// v15: a v14 database gets the TLS resolvers table; resolvers save in order and survive a
// config snapshot round trip.
func TestTLSResolversMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tr15.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`DROP TABLE tls_resolvers`, `PRAGMA user_version = 14`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tc, err := db.GetTLSConfig()
	if err != nil || len(tc.Resolvers) != 0 {
		t.Fatalf("%+v %v", tc, err)
	}
	tc.Resolvers = []string{"9.9.9.9", "1.1.1.1:53"}
	if err := db.SaveTLSConfig(tc); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(t.TempDir(), "snap.db")
	if err := db.SnapshotConfig(snap); err != nil {
		t.Fatal(err)
	}
	tc.Resolvers = nil
	if err := db.SaveTLSConfig(tc); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetTLSConfig(); len(got.Resolvers) != 0 {
		t.Fatalf("cleared resolvers kept: %q", got.Resolvers)
	}
	if err := db.RestoreConfig(snap); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetTLSConfig(); strings.Join(got.Resolvers, " ") != "9.9.9.9 1.1.1.1:53" {
		t.Fatalf("restored resolvers %q", got.Resolvers)
	}
}

// v20: hosts that had fail2ban on keep it ("on"), the rest inherit the global setting,
// which starts off, so no host changes behaviour.
func TestFail2BanModeMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f2b19.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for _, h := range []models.Host{
		{Name: "On", Hostnames: "on.example.com", Type: "reverse_proxy"},
		{Name: "Off", Hostnames: "off.example.com", Type: "reverse_proxy"},
		{Name: "L4", Type: "l4", CustomPorts: "2222"},
	} {
		id, err := db.CreateHost(&h)
		if err != nil {
			t.Fatal(err)
		}
		ids[h.Name] = id
	}
	for _, s := range []string{
		`UPDATE hosts SET fail2ban_mode = ''`,
		fmt.Sprintf(`UPDATE hosts SET fail2ban_enabled = 1 WHERE id IN (%d, %d)`, ids["On"], ids["L4"]),
		`PRAGMA user_version = 19`,
	} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.Fail2BanAllHosts() {
		t.Error("global fail2ban setting starts on")
	}
	want := map[string]struct {
		mode string
		on   bool
	}{"On": {"on", true}, "Off": {"", false}, "L4": {"", false}}
	for name, w := range want {
		h, err := db.GetHost(ids[name])
		if err != nil {
			t.Fatal(err)
		}
		if h.Fail2BanMode != w.mode || h.Fail2BanEnabled != w.on {
			t.Errorf("%s: mode %q enabled %v, want %q %v", name, h.Fail2BanMode, h.Fail2BanEnabled, w.mode, w.on)
		}
	}

	// Turning the global setting on reaches inheriting hosts only.
	gs, err := db.GetGlobalSettings()
	if err != nil {
		t.Fatal(err)
	}
	gs.Fail2BanAllHosts = true
	if err := db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	off, _ := db.GetHost(ids["Off"])
	if !off.Fail2BanEnabled {
		t.Error("inheriting host not on with the global setting on")
	}
	off.Fail2BanMode = "off"
	if err := db.UpdateHost(off); err != nil {
		t.Fatal(err)
	}
	hosts, err := db.ListHosts()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		wantOn := h.ID == ids["On"]
		if h.Fail2BanEnabled != wantOn {
			t.Errorf("%s: enabled %v, want %v", h.Name, h.Fail2BanEnabled, wantOn)
		}
	}
}

// v21: hosts that had the CrowdSec bouncer on keep it ("on"), L4 hosts included; the rest
// inherit the global setting, which starts off.
func TestCrowdSecModeMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cs20.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for _, h := range []models.Host{
		{Name: "On", Hostnames: "on.example.com", Type: "reverse_proxy"},
		{Name: "Off", Hostnames: "off.example.com", Type: "reverse_proxy"},
		{Name: "L4", Type: "l4", CustomPorts: "2222"},
	} {
		id, err := db.CreateHost(&h)
		if err != nil {
			t.Fatal(err)
		}
		ids[h.Name] = id
	}
	for _, s := range []string{
		`UPDATE hosts SET crowdsec_mode = ''`,
		fmt.Sprintf(`UPDATE hosts SET crowdsec_enabled = 1 WHERE id IN (%d, %d)`, ids["On"], ids["L4"]),
		`PRAGMA user_version = 20`,
	} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, cs, _ := db.threatAllHosts(); cs {
		t.Error("global CrowdSec setting starts on")
	}
	for name, w := range map[string]string{"On": "on", "Off": "", "L4": "on"} {
		h, err := db.GetHost(ids[name])
		if err != nil {
			t.Fatal(err)
		}
		if h.CrowdSecMode != w || h.CrowdSecEnabled != (w == "on") {
			t.Errorf("%s: mode %q enabled %v, want %q", name, h.CrowdSecMode, h.CrowdSecEnabled, w)
		}
	}
	gs, err := db.GetGlobalSettings()
	if err != nil {
		t.Fatal(err)
	}
	gs.CrowdSecAllHosts = true
	if err := db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	if h, _ := db.GetHost(ids["Off"]); !h.CrowdSecEnabled || h.Fail2BanEnabled {
		t.Errorf("inheriting host with only the CrowdSec global on: %+v", h)
	}
}

// v22: routes with their own access control keep their own threat blocking; the rest
// inherit the host's.
func TestRouteThreatOverrideMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rt21.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	hid, err := db.CreateHost(&models.Host{Name: "H", Hostnames: "h.example.com", Type: "reverse_proxy"})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[bool]int64{}
	for _, own := range []bool{true, false} {
		id, err := db.CreateRoute(&models.Route{HostID: hid, PathMatcher: fmt.Sprintf("/%v/*", own), Type: "reverse_proxy", AccessOverride: own})
		if err != nil {
			t.Fatal(err)
		}
		ids[own] = id
	}
	for _, s := range []string{`UPDATE routes SET threat_override = 0`, `PRAGMA user_version = 21`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for own, id := range ids {
		r, err := db.GetRoute(id)
		if err != nil {
			t.Fatal(err)
		}
		if r.ThreatOverride != own {
			t.Errorf("route with own access %v: threat_override %v", own, r.ThreatOverride)
		}
	}
	r, _ := db.GetRoute(ids[false])
	r.ThreatOverride = true
	if err := db.UpdateRoute(r); err != nil {
		t.Fatal(err)
	}
	if r, _ = db.GetRoute(ids[false]); !r.ThreatOverride || r.AccessOverride {
		t.Errorf("saved threat-only route: access %v threat %v", r.AccessOverride, r.ThreatOverride)
	}
}

// v23 adds the redirect target and status code to hosts and routes; both round-trip.
func TestRedirectMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "redir22.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	hid, err := db.CreateHost(&models.Host{Name: "Old", Hostnames: "old.example.com", Type: "reverse_proxy"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`ALTER TABLE hosts DROP COLUMN redirect_to`, `ALTER TABLE hosts DROP COLUMN redirect_code`,
		`ALTER TABLE routes DROP COLUMN redirect_to`, `ALTER TABLE routes DROP COLUMN redirect_code`,
		`PRAGMA user_version = 22`,
	} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h, err := db.GetHost(hid)
	if err != nil {
		t.Fatal(err)
	}
	if h.RedirectTo != "" || h.RedirectCode != 302 {
		t.Errorf("upgraded host: to %q code %d", h.RedirectTo, h.RedirectCode)
	}
	h.Type, h.RedirectTo, h.RedirectCode = "redirect", "https://new.example.com{uri}", 301
	if err := db.UpdateHost(h); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetHost(hid); got.RedirectTo != h.RedirectTo || got.RedirectCode != 301 {
		t.Errorf("host redirect not saved: %q %d", got.RedirectTo, got.RedirectCode)
	}
	rid, err := db.CreateRoute(&models.Route{HostID: hid, PathMatcher: "/old/*", Type: "redirect", RedirectTo: "/new{uri}", RedirectCode: 308})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := db.GetRoute(rid); err != nil || r.RedirectTo != "/new{uri}" || r.RedirectCode != 308 {
		t.Errorf("route redirect not saved: %+v %v", r, err)
	}
}

// v29: a Caddy log file that was on keeps both its messages and its requests, as text.
func TestLogFormatsMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs28.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	gs, err := db.GetGlobalSettings()
	if err != nil || gs.CaddyAppLog != "off" || gs.CaddyAccessLog != "off" || gs.CMDdyLog != "" {
		t.Fatalf("defaults %+v %v", gs, err)
	}
	for _, s := range []string{
		`UPDATE global_settings SET caddy_log_file = 1, tunnel_settings = '{"log_to_file":true}'`,
		`PRAGMA user_version = 28`,
	} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if gs, err = db.GetGlobalSettings(); err != nil || gs.CaddyAppLog != "standard" || gs.CaddyAccessLog != "standard" {
		t.Fatalf("migrated %+v %v", gs, err)
	}
	if s := db.GetTunnelSettings(); s.LogFormat != "standard" || s.LogToFile {
		t.Fatalf("tunnel log %q %v", s.LogFormat, s.LogToFile)
	}
}

// v30: AppSec starts off for upgraded hosts, and each host can choose for itself.
func TestAppSecMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "as29.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.CreateHost(&models.Host{Name: "Web", Hostnames: "web.example.com", Type: "reverse_proxy"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`ALTER TABLE hosts DROP COLUMN appsec_mode`, `ALTER TABLE global_settings DROP COLUMN appsec_url`, `PRAGMA user_version = 29`} {
		if _, err := db.conn.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = New(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h, err := db.GetHost(id)
	if err != nil || h.AppSecMode != "" || h.AppSecEnabled {
		t.Fatalf("after upgrade: %q %v %v", h.AppSecMode, h.AppSecEnabled, err)
	}
	gs, err := db.GetGlobalSettings()
	if err != nil {
		t.Fatal(err)
	}
	gs.AppSecAllHosts, gs.AppSecURL, gs.AppSecFailOpen = true, "http://127.0.0.1:7422", true
	if err := db.SaveGlobalSettings(gs); err != nil {
		t.Fatal(err)
	}
	if h, _ = db.GetHost(id); !h.AppSecEnabled {
		t.Error("an inheriting host must follow the global setting")
	}
	h.AppSecMode = "off"
	if err := db.UpdateHost(h); err != nil {
		t.Fatal(err)
	}
	if h, _ = db.GetHost(id); h.AppSecMode != "off" || h.AppSecEnabled {
		t.Errorf("host set to off: %q %v", h.AppSecMode, h.AppSecEnabled)
	}
	if gs, _ = db.GetGlobalSettings(); gs.AppSecURL != "http://127.0.0.1:7422" || !gs.AppSecFailOpen {
		t.Errorf("settings not saved: %+v", gs)
	}
}
