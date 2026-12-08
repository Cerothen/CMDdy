package models

// ErrorPage customises the page Caddy sends for one kind of refused or unmatched request.
// Code is "unknown" (no host matches the name; its mode, redirect and HTML live in
// GlobalSettings.UnknownHost*, only Title and Message are used) or an HTTP status
// ("401", "403", "404", "429"). The pages are global: every host uses them.
type ErrorPage struct {
	Code string `json:"code"`
	// Mode: "default" (Caddy's plain response), "page" (CMDdy's built-in page with
	// Title and Message), "html" (HTML), "redirect" (302 to RedirectURL).
	Mode        string `json:"mode"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	HTML        string `json:"html"`
	RedirectURL string `json:"redirect_url"`
}

// ErrorPageCodes are the status codes with a customisable page, in display order.
var ErrorPageCodes = []string{"401", "403", "404", "429"}

// ErrorPageUnknown is the code of the unknown hosts page.
const ErrorPageUnknown = "unknown"

// ErrorPageModes are the accepted modes of a status page.
var ErrorPageModes = map[string]bool{"default": true, "page": true, "html": true, "redirect": true}
