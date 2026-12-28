package handlers

import (
	"archive/zip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/config"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

// Restoring parts of a full backup from the web UI: the zip is uploaded and inspected,
// the admin picks parts, and those replace what is here. The backup may come from another
// kind of system, so anything that belongs to this one is left alone.

const (
	// MaxBackupSize caps an uploaded backup (it may hold several Caddy builds).
	MaxBackupSize = 4 << 30
	// maxBackupFile caps one unpacked file of a backup.
	maxBackupFile = 4 << 30
	// backupUploadTTL is how long an uploaded backup waits for the choice of parts.
	backupUploadTTL = time.Hour
	// restoreCopiesKept is how many copies of the state before a restore are kept.
	restoreCopiesKept = 3

	backupManifestName = "cmddy-backup.json"
	restoreCopiesDir   = "restore-backups"
	defaultStorageDir  = "data/caddy/data/caddy/"
)

// Parts that are files only (the others are in the database package).
const (
	partBinaries = "binaries"
	partSignIn   = "sign_in"
)

// backupManifest describes the system a backup was made on. Older backups have none.
type backupManifest struct {
	Version   string    `json:"version"`
	Created   time.Time `json:"created"`
	Platform  string    `json:"platform"` // GOOS/GOARCH
	Database  string    `json:"database"` // name in the zip
	DataDir   string    `json:"data_dir"`
	Storage   string    `json:"storage"` // folder of Caddy's certificate storage in the zip
	HTTPPort  int       `json:"http_port"`
	HTTPSPort int       `json:"https_port"`
}

// restorePartInfo is one part of an uploaded backup, as shown for picking.
type restorePartInfo struct {
	Key       string `json:"key"`
	Detail    string `json:"detail"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"` // why it can't be picked
	Default   bool   `json:"default"`
}

// uploadedBackup is a backup waiting for the choice of parts.
type uploadedBackup struct {
	id          string
	dir         string
	manifest    backupManifest
	sameInstall bool
	parts       []restorePartInfo
}

func (b *uploadedBackup) zipPath() string { return filepath.Join(b.dir, "backup.zip") }
func (b *uploadedBackup) dbPath() string  { return filepath.Join(b.dir, "db", "cmddy.db") }

// restoreState holds the uploaded backup; there is one at a time.
type restoreState struct {
	mu     sync.Mutex
	upload *uploadedBackup
}

func (s *restoreState) dropLocked() {
	if s.upload != nil {
		_ = os.RemoveAll(s.upload.dir)
		s.upload = nil
	}
}

func (s *restoreState) drop(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upload == nil || s.upload.id != id {
		return false
	}
	s.dropLocked()
	return true
}

func (h *Handler) restoreTmpDir() string { return filepath.Join(h.dataDir, "tmp") }

// cleanBackupUploads removes uploads left behind by an earlier run.
func (h *Handler) cleanBackupUploads() {
	left, _ := filepath.Glob(filepath.Join(h.restoreTmpDir(), "restore-*"))
	for _, d := range left {
		_ = os.RemoveAll(d)
	}
}

// backupManifest describes this system for a backup made now.
func (h *Handler) backupManifest(dbName, storage string) backupManifest {
	dir := h.dataDir
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	m := backupManifest{Version: AppVersion, Created: time.Now().UTC(), Platform: plugins.TargetPlatform(),
		Database: "data/" + dbName, DataDir: dir, Storage: "caddy-storage/"}
	if rel, err := filepath.Rel(h.dataDir, storage); err == nil && filepath.IsLocal(rel) {
		m.Storage = "data/" + filepath.ToSlash(rel) + "/"
	}
	m.HTTPPort, m.HTTPSPort = h.generator.MainPorts()
	return m
}

// handleUploadBackup (POST /api/backup/upload, the zip as the body) keeps a backup for
// an hour and answers with the parts it holds.
func (h *Handler) handleUploadBackup(w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(time.Hour)) // slow connections
	if err := os.MkdirAll(h.restoreTmpDir(), 0o700); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	dir, err := os.MkdirTemp(h.restoreTmpDir(), "restore-")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	b := &uploadedBackup{id: hex.EncodeToString(id), dir: dir}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := writeStream(b.zipPath(), http.MaxBytesReader(w, r.Body, MaxBackupSize), MaxBackupSize); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the upload failed: "+err.Error())
		return
	}
	if err := h.inspectBackup(b); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.restoring.mu.Lock()
	h.restoring.dropLocked()
	h.restoring.upload, keep = b, true
	h.restoring.mu.Unlock()
	time.AfterFunc(backupUploadTTL, func() { h.restoring.drop(b.id) })
	h.auditLog(r, "backup_upload", "Backup uploaded for a restore")
	middleware.JSONResponse(w, http.StatusOK, map[string]any{
		"id": b.id, "version": b.manifest.Version, "created": b.manifest.Created, "platform": b.manifest.Platform,
		"this_platform": plugins.TargetPlatform(), "same_install": b.sameInstall, "parts": b.parts,
	})
}

// handleDiscardBackup (DELETE /api/backup/upload/{id}) removes an uploaded backup.
func (h *Handler) handleDiscardBackup(w http.ResponseWriter, r *http.Request) {
	h.restoring.drop(r.PathValue("id"))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// writeStream saves up to limit bytes of src as path, replacing it only when complete.
func writeStream(path string, src io.Reader, limit int64) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".incoming-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after the rename
	n, err := io.Copy(f, io.LimitReader(src, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = fmt.Errorf("larger than %d MB", limit>>20)
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func unpackFile(f *zip.File, dest string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	return writeStream(dest, rc, maxBackupFile)
}

// readZipFile returns a small file of a backup.
func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, 1<<20))
}

func findZipFile(zr *zip.Reader, name string) *zip.File {
	for _, f := range zr.File {
		if f.Name == name {
			return f
		}
	}
	return nil
}

// inspectBackup unpacks the backup's database, upgrades that copy to this version's
// schema and lists the parts.
func (h *Handler) inspectBackup(b *uploadedBackup) error {
	zr, err := zip.OpenReader(b.zipPath())
	if err != nil {
		return errors.New("this is not a zip file")
	}
	defer zr.Close()
	m := &b.manifest
	if f := findZipFile(&zr.Reader, backupManifestName); f != nil {
		data, err := readZipFile(f)
		if err == nil {
			err = json.Unmarshal(data, m)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", backupManifestName, err)
		}
	}
	var dbFile *zip.File
	for _, f := range zr.File {
		// Without a manifest: CMDdy writes its database first.
		if f.Name == m.Database || (m.Database == "" && path.Dir(f.Name) == "data" && strings.HasSuffix(f.Name, ".db")) {
			dbFile = f
			break
		}
	}
	if dbFile == nil {
		return errors.New("this is not a full backup from CMDdy: it has no database")
	}
	if err := unpackFile(dbFile, b.dbPath()); err != nil {
		return fmt.Errorf("unpack the database: %w", err)
	}
	if f := findZipFile(&zr.Reader, "data/"+filepath.Base(h.db.KeyPath())); f != nil {
		if err := unpackFile(f, filepath.Join(filepath.Dir(b.dbPath()), filepath.Base(h.db.KeyPath()))); err != nil {
			return fmt.Errorf("unpack the secrets key: %w", err)
		}
		theirs, err1 := readZipFile(f)
		ours, err2 := os.ReadFile(h.db.KeyPath())
		b.sameInstall = err1 == nil && err2 == nil && strings.TrimSpace(string(theirs)) == strings.TrimSpace(string(ours))
	}
	src, err := database.New(b.dbPath())
	if err != nil {
		return fmt.Errorf("open the backup's database: %w", err)
	}
	defer src.Close()
	if v := src.SchemaVersion(); v > database.SchemaVersion {
		return errors.New("this backup is from a newer CMDdy; update CMDdy here first")
	}
	caddyfile, _, err := src.AppliedCaddyfile()
	if err != nil {
		return errors.New("the backup's secret.key is missing or is not the right one, so its passwords and keys can't be read")
	}
	if m.DataDir == "" {
		// Older backups: the applied configuration names the default certificate storage.
		for _, line := range strings.Split(caddyfile, "\n") {
			if storage, ok := strings.CutPrefix(strings.TrimSpace(line), "storage file_system "); ok {
				if dir, ok := strings.CutSuffix(strings.Trim(storage, "\"`"), "/caddy/data/caddy"); ok {
					m.DataDir = dir
				}
			}
		}
	}
	if m.Storage == "" {
		m.Storage = defaultStorageDir
		if slices.ContainsFunc(zr.File, func(f *zip.File) bool { return strings.HasPrefix(f.Name, "caddy-storage/") }) {
			m.Storage = "caddy-storage/"
		}
	}
	var signIn error
	yamlFile := findZipFile(&zr.Reader, "config.yaml")
	if yamlFile == nil {
		signIn = errors.New("the backup has no config.yaml")
	} else if data, err := readZipFile(yamlFile); err != nil {
		signIn = err
	} else if _, _, err := config.ReadSignIn(data); err != nil {
		signIn = fmt.Errorf("the backup's config.yaml: %w", err)
	}
	gs, err := src.GetGlobalSettings()
	if err != nil {
		return err
	}
	if m.HTTPPort == 0 || m.HTTPSPort == 0 {
		m.HTTPPort, m.HTTPSPort = 80, 443
		if gs.HTTPPort > 0 {
			m.HTTPPort = gs.HTTPPort
		}
		if gs.HTTPSPort > 0 {
			m.HTTPSPort = gs.HTTPSPort
		}
	}
	b.parts = h.backupParts(b, src, &zr.Reader, signIn)
	return nil
}

// backupParts lists the parts of a backup, what each holds and whether it can be used here.
func (h *Handler) backupParts(b *uploadedBackup, src *database.DB, zr *zip.Reader, signIn error) []restorePartInfo {
	count := func(n int, what string) string { return fmt.Sprintf("%d %s%s", n, what, plural(n)) }
	rows := func(table, what string) string { return count(src.RowCount(table), what) }
	files := map[string]int{}
	for _, f := range zr.File {
		if part, _ := h.backupFile(b.manifest, f); part != "" {
			files[part]++
		}
	}
	list := func(s ...string) string { return strings.Join(s, ", ") }
	part := func(key, detail string, preset bool, problem string) restorePartInfo {
		return restorePartInfo{Key: key, Detail: detail, Available: problem == "", Reason: problem, Default: preset && problem == ""}
	}
	none := func(empty bool) string {
		if empty {
			return "The backup has none."
		}
		return ""
	}
	portsProblem := ""
	if h.generator.OPNsense() != nil {
		portsProblem = "OPNsense sets the ports: Services > CMDdy > Web Ports."
	}
	usersProblem := ""
	if h.auth.SuperUser() == "" {
		usersProblem = "Set the superuser in config.yaml first, so you can't be locked out."
	}
	binProblem := none(files[partBinaries] == 0)
	if binProblem == "" && b.manifest.Platform != plugins.TargetPlatform() {
		binProblem = "Built for " + b.manifest.Platform + "; they can't run here (" + plugins.TargetPlatform() + ")."
	}
	signInProblem := ""
	if signIn != nil {
		signInProblem = "Can't be read: " + signIn.Error() + "."
	} else if !config.Writable(h.configFile) {
		signInProblem = "CMDdy can't change config.yaml on this system."
	}
	return []restorePartInfo{
		part(database.PartHosts, list(rows("hosts", "host"), rows("routes", "route"), rows("templates", "template")), true, none(src.RowCount("hosts") == 0)),
		part(database.PartThreats, rows("bans", "ban"), true, ""),
		part(database.PartCertificates, list(rows("custom_certs", "own certificate"), rows("wildcard_certs", "wildcard"), rows("dns_providers", "DNS provider"), count(files[database.PartCertificates], "file")), true, ""),
		part(database.PartTunnels, list(rows("tunnel_forwards", "forwarded port"), rows("wg_agents", "agent")), true, ""),
		part(database.PartDNS, list(rows("localdns_servers", "Local DNS server"), rows("ddns_updaters", "Dynamic DNS updater")), true, ""),
		part(database.PartNotifications, rows("notify_channels", "channel"), true, none(src.RowCount("notify_channels") == 0)),
		part(database.PartErrorPages, rows("error_pages", "page"), true, ""),
		part(database.PartMonitoring, "", true, ""),
		part(database.PartCaddy, "", true, ""),
		part(database.PartPlugins, rows("caddy_plugins", "plugin"), true, none(src.RowCount("caddy_plugins") == 0)),
		part(database.PartGeoIP, count(files[database.PartGeoIP], "file"), true, none(files[database.PartGeoIP] == 0)),
		part(partBinaries, count(files[partBinaries], "build"), true, binProblem),
		part(database.PartUsers, list(rows("users", "user"), rows("user_groups", "group"), rows("api_tokens", "API token")), false, usersProblem),
		part(database.PartStatistics, "", false, none(src.RowCount("host_stats") == 0 && src.RowCount("health_events") == 0)),
		part(database.PartPorts, fmt.Sprintf("HTTP %d, HTTPS %d", b.manifest.HTTPPort, b.manifest.HTTPSPort), false, portsProblem),
		part(partSignIn, "", false, signInProblem),
	}
}

// backupFile returns the part a file of a backup belongs to and where it goes here ("" =
// not restored). Builds have no destination: they are checked and installed on their own.
func (h *Handler) backupFile(m backupManifest, f *zip.File) (part, dest string) {
	name := f.Name
	if strings.HasSuffix(name, "/") || strings.Contains(name, `\`) || path.Clean(name) != name || !filepath.IsLocal(filepath.FromSlash(name)) {
		return "", ""
	}
	if rest, ok := strings.CutPrefix(name, m.Storage); ok && m.Storage != "" {
		switch top, _, _ := strings.Cut(rest, "/"); top {
		case "certificates", "acme", "pki":
			gs, _ := h.db.GetGlobalSettings()
			return database.PartCertificates, filepath.Join(h.generator.StoragePath(gs), filepath.FromSlash(rest))
		}
		return "", ""
	}
	rest, ok := strings.CutPrefix(name, "data/")
	if !ok {
		return "", ""
	}
	dest = filepath.Join(h.dataDir, filepath.FromSlash(rest))
	top, sub, inDir := strings.Cut(rest, "/")
	if !inDir {
		if strings.HasSuffix(strings.ToLower(rest), ".basicauth") {
			return database.PartHosts, dest
		}
		return "", ""
	}
	switch top {
	case "security":
		return database.PartHosts, dest
	case "custom-certs":
		return database.PartCertificates, dest
	case "tunnel":
		if !strings.HasSuffix(sub, ".log") {
			return database.PartTunnels, dest
		}
	case "error-pages":
		return database.PartErrorPages, dest
	case "geoip":
		return database.PartGeoIP, dest
	case "bin":
		if filepath.Base(h.plugins.BuiltBinaryPath(sub)) == sub {
			return partBinaries, ""
		}
	}
	return "", ""
}

// handleRestoreBackup (POST /api/backup/restore) replaces the chosen parts:
// {"id": "...", "parts": ["hosts"], "pause": true}. With pause, tunnels, Local DNS and
// Dynamic DNS arrive turned off. The state before is kept in <data>/restore-backups.
func (h *Handler) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID    string   `json:"id"`
		Parts []string `json:"parts"`
		Pause bool     `json:"pause"`
	}
	if err := decodeJSON(r, &in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	h.restoring.mu.Lock()
	defer h.restoring.mu.Unlock()
	b := h.restoring.upload
	if b == nil || b.id != in.ID {
		middleware.ErrorResponse(w, http.StatusNotFound, "the uploaded backup is no longer here; upload it again")
		return
	}
	if len(in.Parts) == 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "pick at least one part")
		return
	}
	slices.Sort(in.Parts)
	in.Parts = slices.Compact(in.Parts)
	for _, p := range in.Parts {
		i := slices.IndexFunc(b.parts, func(x restorePartInfo) bool { return x.Key == p })
		if i < 0 || !b.parts[i].Available {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("%q can't be restored from this backup", p))
			return
		}
	}
	applied, _ := h.appliedText()
	if _, err := h.takeSnapshot(applied, userName(r), "Before restoring a backup", false); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, "could not save the current state first: "+err.Error())
		return
	}
	saved, err := h.saveBeforeRestore()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, "could not save the current state first: "+err.Error())
		return
	}
	selected, err := h.restoreDatabase(b, in.Parts, in.Pause)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, "nothing was restored: "+err.Error())
		return
	}
	warnings := h.restoreFiles(b, in.Parts, saved, selected)
	warnings = append(warnings, h.afterRestore(in.Parts)...)
	h.auditLog(r, "backup_restore", "Restored from a backup: "+strings.Join(in.Parts, ", ")+"; the state before is in "+saved)
	h.restoring.dropLocked()
	middleware.JSONResponse(w, http.StatusOK, map[string]any{"status": "restored", "warnings": warnings, "saved": saved})
}

// saveBeforeRestore copies the database aside and returns the folder, which also takes the
// files a restore replaces.
func (h *Handler) saveBeforeRestore() (string, error) {
	root := filepath.Join(h.dataDir, restoreCopiesDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(root, time.Now().Format("20060102-150405")+"-")
	if err != nil {
		return "", err
	}
	copyPath := filepath.Join(dir, filepath.Base(h.db.Path()))
	if err := h.db.BackupTo(copyPath); err != nil {
		return "", err
	}
	_ = os.Chmod(copyPath, 0o600)
	if old, err := os.ReadDir(root); err == nil { // sorted by name, so oldest first
		for i := 0; i < len(old)-restoreCopiesKept; i++ {
			_ = os.RemoveAll(filepath.Join(root, old[i].Name()))
		}
	}
	return dir, nil
}

// restoreDatabase copies the parts' settings and returns the Caddy build the backup used.
func (h *Handler) restoreDatabase(b *uploadedBackup, parts []string, pause bool) (string, error) {
	// Work on a copy, so a failed attempt can be repeated.
	src, err := database.New(b.dbPath())
	if err != nil {
		return "", err
	}
	work := filepath.Join(b.dir, "work", "cmddy.db")
	_ = os.RemoveAll(filepath.Dir(work))
	if err := os.MkdirAll(filepath.Dir(work), 0o700); err != nil {
		src.Close()
		return "", err
	}
	err = src.BackupTo(work)
	src.Close()
	if err != nil {
		return "", err
	}
	key, err := os.ReadFile(src.KeyPath())
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(work), filepath.Base(src.KeyPath())), key, 0o600); err != nil {
		return "", err
	}
	if src, err = database.New(work); err != nil {
		return "", err
	}
	defer src.Close() // closed before the copy too; closing twice is harmless
	selected := ""
	if gs, err := src.GetGlobalSettings(); err == nil {
		selected = gs.CaddyBinary
	}

	has := func(p string) bool { return slices.Contains(parts, p) }
	opt := database.RestoreOptions{KeepDNSSettings: !b.sameInstall}
	for _, p := range parts {
		if _, ok := database.RestoreParts[p]; ok {
			opt.Parts = append(opt.Parts, p)
		}
	}
	if !has(partSignIn) {
		opt.KeepAccount = h.auth.SuperUser()
	}
	if has(database.PartDNS) {
		if opt.KeepDNSServers, err = h.ownDNSServers(src, b.sameInstall); err != nil {
			return "", err
		}
	}
	if pause {
		if err := src.PauseSync(); err != nil {
			return "", err
		}
	}
	// Hosts and tunnels name Caddy's main ports: follow the ones in use here, unless the
	// backup's ports are restored too.
	from := [2]int{b.manifest.HTTPPort, b.manifest.HTTPSPort}
	var here [2]int
	here[0], here[1] = h.generator.MainPorts()
	if has(database.PartPorts) {
		if err := src.SetMainPorts(from[0], from[1]); err != nil {
			return "", err
		}
	} else if from != here {
		if err := src.MoveMainPorts(from[0], from[1], here[0], here[1]); err != nil {
			return "", err
		}
		if err := src.MoveTunnelPorts(from[0], from[1], here[0], here[1]); err != nil {
			return "", err
		}
	}
	dataDir := h.dataDir
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	if err := src.PrepareRestore(h.db, opt, b.manifest.DataDir, dataDir); err != nil {
		return "", err
	}
	if err := src.Close(); err != nil {
		return "", err
	}
	h.applyMu.Lock()
	defer h.applyMu.Unlock()
	if err := h.db.RestoreParts(work, opt); err != nil {
		return "", err
	}
	if has(database.PartPorts) && from != here {
		if !has(database.PartHosts) {
			err = h.db.MoveMainPorts(here[0], here[1], from[0], from[1])
		}
		if err == nil && !has(database.PartTunnels) {
			err = h.db.MoveTunnelPorts(here[0], here[1], from[0], from[1])
		}
	}
	return selected, err
}

// ownDNSServers returns the Local DNS servers that the CMDdy page in OPNsense set up for
// this firewall. Those of the firewall the backup is from are taken out of src.
func (h *Handler) ownDNSServers(src *database.DB, sameInstall bool) ([]string, error) {
	managed := func(db *database.DB) ([]string, error) {
		v, _, err := db.GetState(database.StateOPNsenseLocalDNS)
		if err != nil || v == "" {
			return nil, err
		}
		var link opnsenseDNSLink
		if err := json.Unmarshal([]byte(v), &link); err != nil || link.Key == "" {
			return nil, err
		}
		servers, err := db.ListLocalDNSServers()
		var ids []string
		for _, s := range servers {
			if s.Config["key"] == link.Key {
				ids = append(ids, s.ID)
			}
		}
		return ids, err
	}
	if !sameInstall {
		theirs, err := managed(src)
		if err != nil {
			return nil, err
		}
		for _, id := range theirs {
			if err := src.DeleteLocalDNSServer(id); err != nil {
				return nil, err
			}
		}
	}
	return managed(h.db)
}

// restoreFiles puts the parts' files in place and returns what went wrong. Files they
// replace are copied to saved first.
func (h *Handler) restoreFiles(b *uploadedBackup, parts []string, saved, selected string) []string {
	warnings := []string{}
	zr, err := zip.OpenReader(b.zipPath())
	if err != nil {
		return append(warnings, "The backup's files could not be read: "+err.Error())
	}
	defer zr.Close()
	var builds []plugins.BuiltBinary
	for _, f := range zr.File {
		part, dest := h.backupFile(b.manifest, f)
		if part == "" || !slices.Contains(parts, part) {
			continue
		}
		var err error
		if part == partBinaries {
			var bin plugins.BuiltBinary
			if bin, err = h.restoreBinary(f); err == nil {
				builds = append(builds, bin)
			}
		} else if err = copyAside(dest, filepath.Join(saved, "files", filepath.FromSlash(f.Name))); err == nil {
			err = unpackFile(f, dest)
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s was not restored: %v", f.Name, err))
		}
	}
	if len(builds) > 0 {
		use := builds[len(builds)-1]
		for _, bin := range builds {
			if bin.Name == selected {
				use = bin
			}
		}
		h.activateBuild(plugins.BuildResult{Name: use.Name, Path: use.Path}) // only when there is no Caddy yet
	}
	if slices.Contains(parts, partSignIn) {
		if err := h.restoreSignIn(&zr.Reader, saved); err != nil {
			warnings = append(warnings, "The superuser sign-in was not restored: "+err.Error())
		} else {
			warnings = append(warnings, "Restart CMDdy to use the backup's superuser sign-in.")
		}
	}
	return warnings
}

func (h *Handler) restoreBinary(f *zip.File) (plugins.BuiltBinary, error) {
	rc, err := f.Open()
	if err != nil {
		return plugins.BuiltBinary{}, err
	}
	defer rc.Close()
	return h.plugins.RestoreBinary(rc, path.Base(f.Name))
}

func (h *Handler) restoreSignIn(zr *zip.Reader, saved string) error {
	f := findZipFile(zr, "config.yaml")
	if f == nil {
		return errors.New("the backup has no config.yaml")
	}
	data, err := readZipFile(f)
	if err != nil {
		return err
	}
	username, hash, err := config.ReadSignIn(data)
	if err != nil {
		return err
	}
	if err := copyAside(h.configFile, filepath.Join(saved, "config.yaml")); err != nil {
		return err
	}
	return config.WriteSignIn(h.configFile, username, hash)
}

// copyAside copies path to dest when it exists.
func copyAside(path, dest string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return writeStream(dest, f, maxBackupFile)
}

// afterRestore makes the running parts of CMDdy use the restored settings and returns
// what needs attention on this system.
func (h *Handler) afterRestore(parts []string) []string {
	has := func(p string) bool { return slices.Contains(parts, p) }
	var warnings []string
	if has(database.PartHosts) {
		// Settings from older versions move to where they are now, as at every start.
		if err := h.db.MigrateStatusPageHosts(); err != nil {
			warnings = append(warnings, "Status page hosts: "+err.Error())
		}
		h.migrateStatusHost()
		h.migratePortalHosts()
		warnings = append(warnings, h.foreignHostSettings()...)
	}
	if has(database.PartCertificates) || has(database.PartUsers) {
		if err := h.syncClientCAFiles(); err != nil {
			warnings = append(warnings, "Client certificates: "+err.Error())
		}
	}
	if has(database.PartCaddy) {
		if gs, err := h.db.GetGlobalSettings(); err == nil {
			h.supervisor.SetLogFormats(gs.CaddyAppLog, gs.CaddyAccessLog)
			h.appLog.Apply(gs.CMDdyLog)
		}
	}
	if has(database.PartTunnels) {
		s := h.db.GetTunnelSettings()
		if s.KeyFile != "" {
			if _, err := os.Stat(s.KeyFile); err != nil {
				warnings = append(warnings, "The SSH tunnel's key file "+s.KeyFile+" is not on this system.")
			}
		}
		h.tunnel.SetLogFormat(s.LogFormat)
		h.tunnel.Restart()
	}
	h.history.InvalidateHosts()
	h.threat.Refresh()
	h.health.Invalidate()
	return warnings
}

// foreignHostSettings lists what hosts refer to on their own system: files that are not
// here, and destinations on the machine itself.
func (h *Handler) foreignHostSettings() []string {
	hosts, err := h.db.ListHosts()
	if err != nil {
		return nil
	}
	var out, local []string
	missing := func(host *models.Host, what, p string) {
		if p == "" || !filepath.IsAbs(p) {
			return
		}
		if _, err := os.Stat(p); err != nil {
			out = append(out, fmt.Sprintf("%s: the %s %s is not on this system.", host.Name, what, p))
		}
	}
	for i := range hosts {
		x := &hosts[i]
		missing(x, "certificate file", x.TLSCertFile)
		missing(x, "key file", x.TLSKeyFile)
		missing(x, "folder", x.RootDir)
		switch strings.ToLower(strings.Trim(x.DestHost, "[]")) {
		case "localhost", "127.0.0.1", "::1":
			local = append(local, x.Name)
		}
	}
	if len(local) > 0 {
		out = append(out, "These hosts send visitors to this machine itself (localhost): "+strings.Join(local, ", ")+". Change them if the service runs elsewhere.")
	}
	return out
}
