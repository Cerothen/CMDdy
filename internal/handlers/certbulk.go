package handlers

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/Cerothen/CMDdy/internal/certs"
	"github.com/Cerothen/CMDdy/internal/middleware"
)

// maxBulkCerts caps one bulk request.
const maxBulkCerts = 500

// handleBulkCerts runs one action on several stored certificates (POST /api/certs/bulk).
// export (a zip of .crt chains) is open to anyone who can see the certificates;
// renew and delete are admin only. Re-issue restarts Caddy once, after every
// certificate has been moved to <data>/cert-backups.
func (h *Handler) handleBulkCerts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string   `json:"action"`
		IDs     []string `json:"ids"`
		Restart *bool    `json:"restart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > maxBulkCerts {
		middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("select 1 to %d certificates", maxBulkCerts))
		return
	}
	storage := h.certStorage()
	switch req.Action {
	case "export":
		h.bulkExportCerts(w, r, storage.Dir, req.IDs)
		return
	case "renew", "delete":
		if !isAdminReq(r) {
			middleware.ErrorResponse(w, http.StatusForbidden, "only admins can re-issue or delete certificates")
			return
		}
	default:
		middleware.ErrorResponse(w, http.StatusBadRequest, "action must be export, renew or delete")
		return
	}
	backups := filepath.Join(h.dataDir, "cert-backups")
	done := []string{}
	failed := map[string]string{}
	for _, id := range req.IDs {
		c, err := certs.Load(storage.Dir, id)
		if err != nil {
			failed[id] = "certificate not found"
			continue
		}
		if _, err := certs.Archive(storage.Dir, id, backups); err != nil {
			failed[id] = err.Error()
			continue
		}
		done = append(done, c.Subject)
	}
	verb := map[string]string{"renew": "re-issue", "delete": "deletion"}[req.Action]
	if len(done) > 0 {
		h.auditLog(r, "cert_bulk_"+req.Action, fmt.Sprintf("Moved %d certificate(s) to %s for %s: %s", len(done), backups, verb, strings.Join(done, ", ")))
	}
	resp := map[string]any{"done": len(done), "failed": failed, "restarted": false}
	if req.Action == "renew" && len(done) > 0 && (req.Restart == nil || *req.Restart) && h.supervisor.Status().Running {
		// Caddy keeps certificates in memory across reloads, so one restart picks them all up.
		_ = h.supervisor.Stop()
		if err := h.supervisor.Start(); err != nil {
			resp["error"] = "certificates moved to backups but Caddy failed to start again: " + err.Error()
			middleware.JSONResponse(w, http.StatusInternalServerError, resp)
			return
		}
		resp["restarted"] = true
	}
	middleware.JSONResponse(w, http.StatusOK, resp)
}

// bulkExportCerts sends a zip with one <name>.crt (the chain, no key) per visible certificate.
func (h *Handler) bulkExportCerts(w http.ResponseWriter, r *http.Request, dir string, ids []string) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	used := map[string]int{}
	n := 0
	for _, id := range ids {
		c, err := certs.Load(dir, id)
		if err != nil || !h.certVisible(r, c) {
			continue
		}
		crt, _, err := certs.Files(dir, id)
		if err != nil {
			continue
		}
		base := strings.ReplaceAll(strings.ReplaceAll(c.Name, "wildcard_", "wildcard"), "*", "wildcard")
		if base == "" {
			base = "certificate"
		}
		used[base]++
		if k := used[base]; k > 1 {
			base = fmt.Sprintf("%s-%d", base, k)
		}
		f, err := zw.Create(base + ".crt")
		if err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, _ = f.Write(crt)
		n++
	}
	if err := zw.Close(); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n == 0 {
		middleware.ErrorResponse(w, http.StatusNotFound, "none of the selected certificates can be exported")
		return
	}
	sendDownload(w, "certificates.zip", "application/zip", buf.Bytes())
}
