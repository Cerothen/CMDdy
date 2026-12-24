package handlers

import (
	"crypto/subtle"
	"net/http"
	"os"

	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// OPNsenseStatsKeyFile holds the key OPNsense's own pages read the global statistics with.
// It lies in the data folder, readable by CMDdy's account and root only.
const OPNsenseStatsKeyFile = "opnsense-stats.key"

// WriteOPNsenseStatsKey makes a new key and saves it to path. The key lasts until CMDdy
// restarts and works while the Statistics API is off. It reads the global statistics and
// adds this firewall's DNS services to Local DNS (see opnsense_localdns.go), nothing else.
func (h *Handler) WriteOPNsenseStatsKey(path string) error {
	key := newToken()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		return err
	}
	h.opnsenseStatsKey = key
	return nil
}

// opnsenseKeyRequest reports whether a request carries the OPNsense key.
func (h *Handler) opnsenseKeyRequest(r *http.Request) bool {
	return h.opnsenseStatsKey != "" && subtle.ConstantTimeCompare([]byte(requestToken(r)), []byte(h.opnsenseStatsKey)) == 1
}

// serveOPNsenseStats answers a request that carries the OPNsense key, and reports whether it did.
func (h *Handler) serveOPNsenseStats(w http.ResponseWriter, r *http.Request) bool {
	if !h.opnsenseKeyRequest(r) {
		return false
	}
	types := map[string]bool{}
	for _, t := range models.StatsTypes {
		types[t] = t != "performance"
	}
	out := h.buildStats(statsOpts{types: types, global: true, settings: true}, nil)
	// OPNsense gives ports 80 and 443 to Caddy only when there is one that runs.
	out["caddy_problem"] = h.caddyRunProblem()
	middleware.JSONResponse(w, http.StatusOK, out)
	return true
}
