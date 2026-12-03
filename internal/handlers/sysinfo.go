package handlers

import (
	"net/http"

	"github.com/Cerothen/CMDdy/internal/middleware"
)

// GET /api/dashboard/system: host OS statistics (CPU, memory, load, disks, network,
// uptime) for the dashboard's system widgets. Rates are measured since the previous
// call, so the dashboard's polling interval sets their window.
func (h *Handler) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.sys.Sample(h.dataDir))
}
