package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Cerothen/CMDdy/internal/errpages"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
)

// errorPagesList is every page (unknown hosts first), stored or default.
func (h *Handler) errorPagesList() []models.ErrorPage {
	stored, _ := h.db.GetErrorPages()
	out := make([]models.ErrorPage, 0, len(models.ErrorPageCodes)+1)
	for _, code := range append([]string{models.ErrorPageUnknown}, models.ErrorPageCodes...) {
		p, ok := stored[code]
		if !ok {
			p = models.ErrorPage{Code: code}
		}
		out = append(out, errpages.Normalize(p))
	}
	return out
}

// errorPagesResponse is the pages, their variables, where Custom HTML pages are kept and
// the folder of on-disk pages without a path of their own.
func (h *Handler) errorPagesResponse() map[string]any {
	return map[string]any{"pages": h.errorPagesList(), "vars": errpages.Vars,
		"storage": h.db.GetErrorPageStorage(), "dir": h.generator.ErrorPageDir()}
}

func (h *Handler) handleGetErrorPages(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.errorPagesResponse())
}

// validErrorPage checks one page; it returns the normalized page.
func (h *Handler) validErrorPage(p models.ErrorPage) (models.ErrorPage, error) {
	known := p.Code == models.ErrorPageUnknown
	for _, c := range models.ErrorPageCodes {
		known = known || c == p.Code
	}
	if !known {
		return p, fmt.Errorf("unknown error page %q", p.Code)
	}
	if p.Mode != "" && !models.ErrorPageModes[p.Mode] {
		return p, fmt.Errorf("error page %s: unknown mode %q", p.Code, p.Mode)
	}
	p = errpages.Normalize(p)
	if len(p.Title) > 200 || len(p.Message) > 2000 || len(p.HTML) > 256<<10 {
		return p, fmt.Errorf("error page %s: title, message or HTML is too long", p.Code)
	}
	if p.Mode == "redirect" {
		if !strings.HasPrefix(p.RedirectURL, "http://") && !strings.HasPrefix(p.RedirectURL, "https://") && !strings.HasPrefix(p.RedirectURL, "/") {
			return p, fmt.Errorf("error page %s: the redirect must be an http:// or https:// URL or a path", p.Code)
		}
		if err := singleToken("Redirect URL", p.RedirectURL); err != nil {
			return p, err
		}
	}
	if err := h.generator.CheckErrorPagePath(p.Path); err != nil {
		return p, err
	}
	// The texts reach Caddy, which fills placeholders into them ({file.*} could read a key).
	if err := h.checkCode(p.Title, p.Message, p.HTML, p.RedirectURL); err != nil {
		return p, err
	}
	return p, nil
}

func (h *Handler) handleSaveErrorPages(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pages   []models.ErrorPage `json:"pages"`
		Storage string             `json:"storage"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	prevStorage := h.db.GetErrorPageStorage()
	storage := ""
	if in.Storage != "" && in.Storage != prevStorage {
		if in.Storage != models.ErrorPageStorageCaddyfile && in.Storage != models.ErrorPageStorageDisk {
			middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("unknown error page storage %q", in.Storage))
			return
		}
		storage = in.Storage
	}
	prev := map[string]models.ErrorPage{}
	for _, p := range h.errorPagesList() {
		prev[p.Code] = p
	}
	var save []models.ErrorPage
	pathChanged := false
	for _, p := range in.Pages {
		v, err := h.validErrorPage(p)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
		if v != prev[v.Code] {
			save = append(save, v)
			pathChanged = pathChanged || v.Path != prev[v.Code].Path
		}
	}
	// On-disk pages run through Caddy's templates handler, which can read files: only
	// admins choose where pages are kept and which files are served.
	if (storage != "" || pathChanged) && !h.isAdminReq(r) {
		middleware.ErrorResponse(w, http.StatusForbidden, "only admins can change where custom error pages are stored")
		return
	}
	if len(save) > 0 || storage != "" {
		if err := h.db.SaveErrorPagesStorage(storage, save); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		codes := make([]string, 0, len(save)+1)
		if storage != "" {
			codes = append(codes, "storage="+storage)
		}
		for _, p := range save {
			codes = append(codes, p.Code+"="+p.Mode)
		}
		h.auditLog(r, "settings_update", "Updated error pages: "+strings.Join(codes, ", "))
	}
	middleware.JSONResponse(w, http.StatusOK, h.errorPagesResponse())
}

// handleErrorPagePreview renders a page as it would look, with sample values.
func (h *Handler) handleErrorPagePreview(w http.ResponseWriter, r *http.Request) {
	var in models.ErrorPage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	mode := in.Mode
	if mode != "html" {
		mode = "page"
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"html": errpages.Preview(errpages.Normalize(in), mode)})
}
