package handlers

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

type bulkRequest struct {
	IDs    []int64            `json:"ids"`
	Action string             `json:"action"` // enable, disable, maint_on/off, add_tag, remove_tag, health, color, delete, export, export_zip
	Tag    string             `json:"tag"`
	Color  string             `json:"color"`
	Health *models.HostHealth `json:"health"`
	// HealthFields limits a health action to these fields (empty = replace the whole check).
	HealthFields []string `json:"health_fields"`
}

type bulkResult struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Error string `json:"error,omitempty"`
}

func applyHealthFields(dst *models.HostHealth, src models.HostHealth, fields []string) {
	if len(fields) == 0 {
		*dst = src
		return
	}
	for _, f := range fields {
		switch f {
		case "mode":
			dst.Mode = src.Mode
		case "target":
			dst.Target = src.Target
		case "expect_status":
			dst.ExpectStatus = src.ExpectStatus
		case "expect_body":
			dst.ExpectBody = src.ExpectBody
		case "skip_tls_verify":
			dst.SkipTLSVerify = src.SkipTLSVerify
		case "interval_sec":
			dst.IntervalSec = src.IntervalSec
		case "timeout_sec":
			dst.TimeoutSec = src.TimeoutSec
		case "down_after_sec":
			dst.DownAfterSec = src.DownAfterSec
		case "down_page":
			dst.DownPage = src.DownPage
		}
	}
}

// handleBulkHosts runs one action on several hosts. Hosts the user may not edit are reported, not changed.
func (h *Handler) handleBulkHosts(w http.ResponseWriter, r *http.Request) {
	var in bulkRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.IDs) == 0 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "choose at least one host")
		return
	}
	in.Tag = strings.TrimSpace(in.Tag)
	switch in.Action {
	case "enable", "disable", "delete", "export", "export_zip", "maint_on", "maint_off":
	case "add_tag", "remove_tag":
		if in.Tag == "" {
			middleware.ErrorResponse(w, http.StatusBadRequest, "enter a tag")
			return
		}
	case "color":
		in.Color = strings.TrimSpace(in.Color)
		if in.Color != "" && !strings.HasPrefix(in.Color, "#") {
			in.Color = "#" + in.Color
		}
		if err := colourValue(in.Color); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	case "health":
		if in.Health == nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, "health settings missing")
			return
		}
	default:
		middleware.ErrorResponse(w, http.StatusBadRequest, "unknown action")
		return
	}

	results := []bulkResult{}
	needsApply, maint := 0, false
	var bundles []interface{}
	var names []string
	changed := 0
	for _, id := range in.IDs {
		host, err := h.db.GetHost(id)
		if err != nil || host == nil {
			results = append(results, bulkResult{ID: id, Error: "not found"})
			continue
		}
		res := bulkResult{ID: id, Name: host.Name}
		if !h.canEditHost(r, host) {
			res.Error = "no edit permission"
			results = append(results, res)
			continue
		}
		upd := *host
		switch in.Action {
		case "maint_on", "maint_off":
			if host.Type == "l4" {
				res.Error = "L4 hosts have no maintenance page"
			} else if secs := h.auth.HostSections(h.session(r), host.SecurityTag); len(secs) > 0 && !slices.Contains(secs, "health") {
				res.Error = "no permission for maintenance"
			} else if na, err := h.setMaintenance(host, in.Action == "maint_on"); err != nil {
				res.Error = err.Error()
			} else {
				changed++
				if na {
					needsApply++
				}
				maint = true
			}
			results = append(results, res)
			continue
		case "export", "export_zip":
			b, err := h.buildHostBundle(host)
			if err != nil {
				res.Error = err.Error()
			} else {
				bundles = append(bundles, b)
				names = append(names, host.Name)
			}
			results = append(results, res)
			continue
		case "delete":
			if host.Type == models.HostTypePortal {
				res.Error = errPortalHostDelete.Error()
			} else if err := h.db.DeleteHost(id); err != nil {
				res.Error = err.Error()
			} else {
				changed++
			}
			results = append(results, res)
			continue
		case "enable":
			upd.Enabled = true
		case "disable":
			upd.Enabled = false
		case "add_tag":
			tags := models.SplitTags(upd.SecurityTag)
			has := false
			for _, t := range tags {
				if strings.EqualFold(t, in.Tag) {
					has = true
				}
			}
			if !has {
				tags = append(tags, in.Tag)
			}
			upd.SecurityTag = strings.Join(tags, "\n")
		case "remove_tag":
			var keep []string
			for _, t := range models.SplitTags(upd.SecurityTag) {
				if !strings.EqualFold(t, in.Tag) {
					keep = append(keep, t)
				}
			}
			upd.SecurityTag = strings.Join(keep, "\n")
		case "color":
			upd.Color = in.Color
		case "health":
			applyHealthFields(&upd.Health, *in.Health, in.HealthFields)
		}
		if err := firstErr(normalizeHost(&upd), h.checkHostRefs(&upd)); err != nil {
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		if !h.canEditHost(r, &upd) {
			res.Error = "you cannot assign this security tag"
			results = append(results, res)
			continue
		}
		if err := h.db.UpdateHost(&upd); err != nil {
			res.Error = err.Error()
		} else {
			changed++
		}
		results = append(results, res)
	}
	if in.Action == "export" {
		data, _ := json.MarshalIndent(map[string]interface{}{"format": "cmddy-hosts", "exported_at": time.Now(), "hosts": bundles}, "", "  ")
		h.auditLog(r, "host_export", fmt.Sprintf("Exported %d hosts", len(bundles)))
		sendDownload(w, "hosts-"+time.Now().Format("20060102")+".hosts.json", "application/json", data)
		return
	}
	if in.Action == "export_zip" {
		data, err := zipHostBundles(names, bundles)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.auditLog(r, "host_export", fmt.Sprintf("Exported %d hosts (zip)", len(bundles)))
		sendDownload(w, "hosts-"+time.Now().Format("20060102")+".zip", "application/zip", data)
		return
	}
	if maint {
		h.syncMaintenance()
	}
	if changed > 0 {
		h.syncStatusFromHosts()
		h.health.Invalidate()
		h.threat.Refresh()
		h.auditLog(r, "host_bulk_"+in.Action, fmt.Sprintf("Bulk %s on %d hosts", strings.ReplaceAll(in.Action, "_", " "), changed))
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"results": results, "changed": changed, "needs_apply": needsApply})
}

// handleHealthProviders returns the live state of the sign-in (forward auth) servers.
func (h *Handler) handleHealthProviders(w http.ResponseWriter, r *http.Request) {
	prov := h.health.Providers()
	data, _ := h.appliedText()
	for id, st := range prov {
		st.PageApplied = strings.Contains(data, health.AuthCaddyPageFile(id))
		prov[id] = st
	}
	middleware.JSONResponse(w, http.StatusOK, prov)
}

// zipHostBundles packs one <name>.host.json per host (the single-host export format).
func zipHostBundles(names []string, bundles []interface{}) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	used := map[string]int{}
	for i, b := range bundles {
		base := slugify(names[i])
		if base == "" {
			base = "host"
		}
		used[base]++
		if n := used[base]; n > 1 {
			base = fmt.Sprintf("%s-%d", base, n)
		}
		f, err := zw.Create(base + ".host.json")
		if err != nil {
			return nil, err
		}
		data, _ := json.MarshalIndent(b, "", "  ")
		if _, err := f.Write(data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
