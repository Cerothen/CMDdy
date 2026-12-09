package models

// ErrorPage customises the page Caddy sends for one kind of refused or unmatched request.
// Code is "unknown" (no host matches the name; its mode, redirect and HTML live in
// GlobalSettings.UnknownHost*, only Title and Message are used) or an HTTP status
// ("401", "403", "404", "429", "500", "502", "503", "504"). The pages are global: every
// host uses them. The 5xx pages cover errors Caddy itself raises (a backend it can't
// reach or that times out); a backend's own 5xx responses pass through unchanged.
type ErrorPage struct {
	Code string `json:"code"`
	// Mode: "default" (Caddy's plain response), "page" (CMDdy's built-in page with
	// Title and Message), "html" (HTML), "redirect" (302 to RedirectURL).
	Mode        string `json:"mode"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	HTML        string `json:"html"`
	RedirectURL string `json:"redirect_url"`
	// Path is the page's file when Custom HTML pages are stored on disk; "" = the default
	// file in the data folder (error-pages/<code>.html).
	Path string `json:"path"`
}

// ErrorPageCodes are the status codes with a customisable page, in display order.
var ErrorPageCodes = []string{"401", "403", "404", "429", "500", "502", "503", "504"}

// ErrorPageUnknown is the code of the unknown hosts page.
const ErrorPageUnknown = "unknown"

// ErrorPageModes are the accepted modes of a status page.
var ErrorPageModes = map[string]bool{"default": true, "page": true, "html": true, "redirect": true}

// Where Custom HTML pages are kept: in the Caddyfile (the stored HTML) or in files on
// disk that Caddy reads on each request.
const (
	ErrorPageStorageCaddyfile = "caddyfile"
	ErrorPageStorageDisk      = "disk"
)
