package handlers

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/middleware"
)

// snapshotKeepMax caps the configurable number of kept snapshots.
const snapshotKeepMax = 1000

var snapNameRe = regexp.MustCompile(`^\d{8}-\d{6}(-\d+)?$`)

type snapshotMeta struct {
	Name     string    `json:"name"`
	Time     time.Time `json:"time"`
	By       string    `json:"by"`
	Note     string    `json:"note"`
	Hosts    int       `json:"hosts"`
	Bytes    int64     `json:"bytes"`
	HasDB    bool      `json:"has_db"`
	Current  bool      `json:"current"` // its Caddyfile matches the applied one
	Restored string    `json:"restored,omitempty"`
	// Pinned snapshots don't count toward the limit and are never removed automatically.
	Pinned bool `json:"pinned"`
}

func (h *Handler) snapshotDir() string { return filepath.Join(h.dataDir, "history") }

// readSnapCaddyfile reads a snapshot's Caddyfile (encrypted; older snapshots are plain).
func (h *Handler) readSnapCaddyfile(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "Caddyfile"))
	if err != nil {
		return "", err
	}
	return h.db.OpenText(string(b))
}

// sealSnapshots encrypts the Caddyfiles of snapshots taken by older versions in place.
func (h *Handler) sealSnapshots() {
	entries, err := os.ReadDir(h.snapshotDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !snapNameRe.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(h.snapshotDir(), e.Name(), "Caddyfile")
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			continue
		}
		sealed, err := h.db.SealText(string(b))
		if err != nil || sealed == string(b) {
			continue
		}
		tmp := p + ".tmp"
		if os.WriteFile(tmp, []byte(sealed), 0o600) == nil {
			_ = os.Rename(tmp, p)
		}
	}
}

// takeSnapshot saves the applied Caddyfile and the configuration tables.
// When the Caddyfile is the same as the newest snapshot's and onlyIfChanged is set, nothing is saved.
func (h *Handler) takeSnapshot(caddyfile, by, note string, onlyIfChanged bool) (*snapshotMeta, error) {
	root := h.snapshotDir()
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if onlyIfChanged {
		if list := h.listSnapshots(); len(list) > 0 {
			if prev, err := h.readSnapCaddyfile(filepath.Join(root, list[0].Name)); err == nil && prev == caddyfile {
				return nil, nil
			}
		}
	}
	now := time.Now()
	base := now.Format("20060102-150405")
	name := base
	// Several snapshots in one second get -2, -3...: always after the highest one taken
	// in that second, so a pruned name is never reused out of order.
	if next := nextSnapshotSuffix(root, base); next > 1 {
		name = fmt.Sprintf("%s-%d", base, next)
	}
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Encrypted like the settings it comes from: snapshots never hold secrets in plain text.
	sealed, err := h.db.SealText(caddyfile)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte(sealed), 0o600); err != nil {
		return nil, err
	}
	meta := snapshotMeta{Name: name, Time: now, By: by, Note: note, Bytes: int64(len(caddyfile))}
	if err := h.db.SnapshotConfig(filepath.Join(dir, "config.db")); err == nil {
		meta.HasDB = true
	} else {
		meta.Note = strings.TrimSpace(meta.Note + " (settings not saved: " + err.Error() + ")")
	}
	if hosts, err := h.db.ListHosts(); err == nil {
		meta.Hosts = len(hosts)
	}
	_ = writeSnapshotMeta(dir, meta)
	h.pruneSnapshots()
	return &meta, nil
}

// snapNameKey splits a snapshot name into its time part and its same-second number.
func snapNameKey(name string) (string, int) {
	base, n := name, 1
	if len(name) > 15 && name[15] == '-' {
		base = name[:15]
		if v, err := strconv.Atoi(name[16:]); err == nil {
			n = v
		}
	}
	return base, n
}

// nextSnapshotSuffix returns the number for a new snapshot taken in the second base
// (1 = no suffix).
func nextSnapshotSuffix(root, base string) int {
	entries, _ := os.ReadDir(root)
	next := 1
	for _, e := range entries {
		if b, n := snapNameKey(e.Name()); b == base && n+1 > next {
			next = n + 1
		}
	}
	return next
}

// pruneSnapshots removes the oldest unpinned snapshots beyond the configured limit.
func (h *Handler) pruneSnapshots() {
	keep := h.db.SnapshotKeep()
	n := 0
	for _, s := range h.listSnapshots() {
		if s.Pinned {
			continue
		}
		if n++; n > keep {
			_ = os.RemoveAll(filepath.Join(h.snapshotDir(), s.Name))
		}
	}
}

// writeSnapshotMeta saves m as dir/meta.json.
func writeSnapshotMeta(dir string, m snapshotMeta) error {
	m.Current = false
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(filepath.Join(dir, "meta.json"), b, 0o600)
}

// listSnapshots returns snapshots newest first.
func (h *Handler) listSnapshots() []snapshotMeta {
	entries, err := os.ReadDir(h.snapshotDir())
	if err != nil {
		return []snapshotMeta{}
	}
	applied, _ := h.appliedText()
	out := []snapshotMeta{}
	for _, e := range entries {
		if !e.IsDir() || !snapNameRe.MatchString(e.Name()) {
			continue
		}
		dir := filepath.Join(h.snapshotDir(), e.Name())
		var m snapshotMeta
		if b, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
			_ = json.Unmarshal(b, &m)
		}
		m.Name = e.Name()
		if m.Time.IsZero() {
			if t, err := time.ParseInLocation("20060102-150405", e.Name()[:15], time.Local); err == nil {
				m.Time = t
			}
		}
		if cf, err := h.readSnapCaddyfile(dir); err == nil {
			m.Bytes = int64(len(cf))
			m.Current = len(applied) > 0 && cf == applied
		}
		_, err := os.Stat(filepath.Join(dir, "config.db"))
		m.HasDB = err == nil
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		bi, ni := snapNameKey(out[i].Name)
		bj, nj := snapNameKey(out[j].Name)
		if bi != bj {
			return bi > bj
		}
		return ni > nj
	})
	return out
}

func (h *Handler) snapshotPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if !snapNameRe.MatchString(name) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid snapshot name")
		return "", false
	}
	dir := filepath.Join(h.snapshotDir(), name)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		middleware.ErrorResponse(w, http.StatusNotFound, "snapshot not found")
		return "", false
	}
	return dir, true
}

// GET /api/snapshots?page=1&per_page=20: snapshots newest first, one page at a time.
func (h *Handler) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	list := h.listSnapshots()
	pinned := 0
	for _, s := range list {
		if s.Pinned {
			pinned++
		}
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	if per <= 0 || per > 200 {
		per = 20
	}
	pages := (len(list) + per - 1) / per
	if pages < 1 {
		pages = 1
	}
	if page < 1 {
		page = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * per
	end := min(start+per, len(list))
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"snapshots": list[start:end], "total": len(list), "page": page, "per_page": per, "pages": pages,
		"keep": h.db.SnapshotKeep(), "pinned": pinned,
	})
}

// PUT /api/snapshots/settings {"keep": n} (admin): how many unpinned snapshots are kept.
func (h *Handler) handleSnapshotSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Keep int `json:"keep"`
	}
	if err := decodeJSON(r, &in); err != nil || in.Keep < 1 || in.Keep > snapshotKeepMax {
		middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("keep must be between 1 and %d", snapshotKeepMax))
		return
	}
	if err := h.db.SetSnapshotKeep(in.Keep); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.pruneSnapshots()
	h.auditLog(r, "snapshot_settings", fmt.Sprintf("Config history keeps %d snapshots", in.Keep))
	middleware.JSONResponse(w, http.StatusOK, map[string]int{"keep": in.Keep})
}

// POST /api/snapshots/{name}/pin {"pinned": bool}: a pinned snapshot is kept for good
// and doesn't count toward the limit.
func (h *Handler) handlePinSnapshot(w http.ResponseWriter, r *http.Request) {
	dir, ok := h.snapshotPath(w, r)
	if !ok {
		return
	}
	var in struct {
		Pinned bool `json:"pinned"`
	}
	if err := decodeJSON(r, &in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var m snapshotMeta
	if b, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	name := filepath.Base(dir)
	m.Name = name
	if m.Time.IsZero() {
		if t, err := time.ParseInLocation("20060102-150405", name[:15], time.Local); err == nil {
			m.Time = t
		}
	}
	m.Pinned = in.Pinned
	if err := writeSnapshotMeta(dir, m); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !in.Pinned {
		h.pruneSnapshots()
	}
	verb := "unpinned"
	if in.Pinned {
		verb = "pinned"
	}
	h.auditLog(r, "snapshot_pin", "Config snapshot "+name+" "+verb)
	middleware.JSONResponse(w, http.StatusOK, map[string]bool{"pinned": in.Pinned})
}

func (h *Handler) handleCreateSnapshot(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Note string `json:"note"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	applied, _ := h.appliedText()
	note := strings.TrimSpace(in.Note)
	if note == "" {
		note = "Manual snapshot"
	}
	m, err := h.takeSnapshot(string(applied), userName(r), note, false)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "snapshot_create", "Config snapshot "+m.Name+" saved")
	middleware.JSONResponse(w, http.StatusOK, m)
}

func (h *Handler) handleSnapshotCaddyfile(w http.ResponseWriter, r *http.Request) {
	dir, ok := h.snapshotPath(w, r)
	if !ok {
		return
	}
	cf, err := h.readSnapCaddyfile(dir)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "this snapshot has no Caddyfile")
		return
	}
	b := []byte(cf)
	applied, _ := h.appliedText()
	snap := caddyfile.Redact(string(b))
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"caddyfile": snap,
		"redacted":  snap != string(b),
		// diff from the snapshot to what is applied now
		"diff": diffLines(snap, caddyfile.Redact(string(applied)), 3),
	})
}

func (h *Handler) handleDeleteSnapshot(w http.ResponseWriter, r *http.Request) {
	dir, ok := h.snapshotPath(w, r)
	if !ok {
		return
	}
	if err := os.RemoveAll(dir); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "snapshot_delete", "Config snapshot "+filepath.Base(dir)+" deleted")
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleRestoreSnapshot puts a snapshot's settings back. The current state is saved as a
// snapshot first, so a restore can itself be undone. Changes are pending until applied.
func (h *Handler) handleRestoreSnapshot(w http.ResponseWriter, r *http.Request) {
	dir, ok := h.snapshotPath(w, r)
	if !ok {
		return
	}
	dbFile := filepath.Join(dir, "config.db")
	if _, err := os.Stat(dbFile); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "this snapshot has no saved settings (Caddyfile only)")
		return
	}
	name := filepath.Base(dir)
	applied, _ := h.appliedText()
	if _, err := h.takeSnapshot(applied, userName(r), "Before restoring "+name, false); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, "could not save the current state first: "+err.Error())
		return
	}
	if err := h.db.RestoreConfig(dbFile); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.threat.Refresh()
	h.health.Invalidate()
	h.auditLog(r, "snapshot_restore", "Config restored from snapshot "+name+" (pending until applied)")
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "restored"})
}

func userName(r *http.Request) string {
	if s := middleware.GetUserFromContext(r); s != nil {
		return s.Username
	}
	return "system"
}

// ---------- full backup ----------

// handleFullBackup streams a zip with everything needed to rebuild this install:
// the database (which holds the applied Caddyfile), config.yaml, basic auth files and Caddy's
// certificate storage. Caddy builds are included when asked for; build folders are left out.
func (h *Handler) handleFullBackup(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	withHistory := q.Get("history") == "1"
	withGeoIP := q.Get("geoip") == "1"
	withBinaries := q.Get("binaries") == "1"

	tmp, err := os.MkdirTemp("", "cmddy-backup-")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(tmp)
	// The copy keeps the database's own file name so it restores over the same file.
	dbName := filepath.Base(h.db.Path())
	if dbName == "" || dbName == "." || dbName == string(filepath.Separator) {
		dbName = "cmddy.db"
	}
	dbCopy := filepath.Join(tmp, dbName)
	if err := h.db.BackupTo(dbCopy); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, "database copy failed: "+err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cmddy-backup-%s.zip"`, time.Now().Format("20060102-150405")))
	zw := zip.NewWriter(w)
	defer zw.Close()

	addFile := func(src, name string) {
		f, err := os.Open(src)
		if err != nil {
			return
		}
		defer f.Close()
		st, _ := f.Stat()
		hdr := &zip.FileHeader{Name: filepath.ToSlash(name), Method: zip.Deflate}
		if st != nil {
			hdr.Modified = st.ModTime()
		}
		zf, err := zw.CreateHeader(hdr)
		if err != nil {
			return
		}
		_, _ = io.Copy(zf, f)
	}
	gs, _ := h.db.GetGlobalSettings()
	storage := filepath.Clean(h.generator.StoragePath(gs))
	manifest, _ := json.MarshalIndent(h.backupManifest(dbName, storage), "", "  ")
	if zf, err := zw.Create(backupManifestName); err == nil {
		_, _ = zf.Write(manifest)
	}
	addFile(dbCopy, "data/"+dbName)
	if h.configFile != "" {
		addFile(h.configFile, "config.yaml")
	}

	dbPath := filepath.Clean(h.db.Path())
	skipTop := map[string]bool{"bin": true, "build": true, "go": true, "health": true, "logs": true, "tmp": true, restoreCopiesDir: true}
	if !withHistory {
		skipTop["history"] = true
	}
	if !withGeoIP {
		skipTop["geoip"] = true
	}
	_ = filepath.WalkDir(h.dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(h.dataDir, p)
		if rel == "." {
			return nil
		}
		top := strings.SplitN(filepath.ToSlash(rel), "/", 2)[0]
		if d.IsDir() {
			if skipTop[top] && !strings.HasPrefix(storage, filepath.Clean(p)) {
				return filepath.SkipDir
			}
			return nil
		}
		base := strings.ToLower(d.Name())
		cp := filepath.Clean(p)
		if cp == dbPath || cp == dbPath+"-wal" || cp == dbPath+"-shm" || strings.HasSuffix(base, ".db-wal") || strings.HasSuffix(base, ".db-shm") {
			return nil
		}
		if strings.HasSuffix(base, ".exe") || base == "caddy" || strings.HasSuffix(base, ".old") || base == "go" {
			return nil
		}
		if cp == filepath.Clean(h.configFile) {
			return nil
		}
		addFile(p, "data/"+rel)
		return nil
	})
	// The key for encrypted settings sits next to the database; without it the
	// restored database cannot decrypt DNS credentials and other stored secrets.
	if rel, err := filepath.Rel(h.dataDir, h.db.KeyPath()); err != nil || strings.HasPrefix(rel, "..") {
		addFile(h.db.KeyPath(), "data/"+filepath.Base(h.db.KeyPath()))
	}
	// Certificate storage outside the data directory.
	if rel, err := filepath.Rel(h.dataDir, storage); err != nil || strings.HasPrefix(rel, "..") {
		_ = filepath.WalkDir(storage, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(storage, p)
			addFile(p, "caddy-storage/"+rel)
			return nil
		})
	}
	if withBinaries {
		for _, b := range h.plugins.ListBuiltBinaries() {
			addFile(b.Path, "data/bin/"+b.Name)
		}
	}
	readme := "CMDdy backup made " + time.Now().Format(time.RFC1123) + "\n\n" +
		"To restore all or some of it, also on another kind of system: open CMDdy and choose\n" +
		"CMDdy Settings > History & Backup > Restore a Backup.\n\n" +
		"To restore everything by hand: stop CMDdy, copy the files in data/ into your data directory\n" +
		"(and config.yaml next to the program), then start it again.\n"
	if zf, err := zw.Create("README.txt"); err == nil {
		_, _ = zf.Write([]byte(readme))
	}
	h.auditLog(r, "backup_download", "Full backup downloaded")
}
