// Package errpages renders the error pages Caddy sends (unknown hosts, 401, 403, 404,
// 429, 500, 502, 503, 504): CMDdy's built-in page or the admin's HTML, with {{variable}} tokens that Caddy's
// templates handler fills per request, HTML-escaped.
package errpages

import (
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Var is one {{name}} token a page can use.
type Var struct {
	Name   string `json:"name"`
	Desc   string `json:"desc"`
	Sample string `json:"sample"`
	// action is the template action (between Open and Close) Caddy runs; "" = fixed text.
	action string
}

// Template delimiters for Caddy's templates handler. Anything else in a page, {{ }}
// included, is plain text: Open is taken out of the page text first.
const (
	Open  = "[%"
	Close = "%]"
)

// Vars lists the tokens in the order the UI shows them.
var Vars = []Var{
	{Name: "host", Desc: "Hostname the visitor asked for", Sample: "app.example.com", action: `.Req.Host | html`},
	{Name: "path", Desc: "Requested path", Sample: "/admin/login", action: `.Req.URL.Path | html`},
	{Name: "uri", Desc: "Requested path and query string", Sample: "/admin/login?next=%2F", action: `.Req.URL.RequestURI | html`},
	{Name: "method", Desc: "HTTP method", Sample: "GET", action: `.Req.Method | html`},
	{Name: "client_ip", Desc: "Visitor's IP address (after trusted proxies)", Sample: "203.0.113.7", action: `.ClientIP | html`},
	{Name: "time", Desc: "Server time of the request", Sample: "2026-12-08 21:30:00 UTC", action: `now | date "2006-01-02 15:04:05 MST"`},
	{Name: "status", Desc: "Status code", Sample: "403"},
	{Name: "status_text", Desc: "Status name", Sample: "Forbidden"},
	{Name: "title", Desc: "The page's title setting", Sample: "Access Denied"},
	{Name: "message", Desc: "The page's message setting", Sample: "You don't have permission to view this page."},
}

var tokenRe = regexp.MustCompile(`\{\{\s*([a-z_]+)\s*\}\}`)

// Defaults are the built-in titles and messages.
var Defaults = map[string][2]string{
	models.ErrorPageUnknown: {"Site Not Found", "There is no site at {{host}}."},
	"401":                   {"Sign-In Required", "You need to sign in to view this page."},
	"403":                   {"Access Denied", "You don't have permission to view this page."},
	"404":                   {"Page Not Found", "The page {{path}} doesn't exist."},
	"429":                   {"Too Many Requests", "You're sending requests too quickly. Wait a moment and try again."},
	"500":                   {"Something Went Wrong", "The server hit an error while handling {{path}}. Try again in a moment."},
	"502":                   {"Service Unreachable", "The service behind {{host}} isn't answering. Try again in a moment."},
	"503":                   {"Service Unavailable", "{{host}} is temporarily unavailable. Try again shortly."},
	"504":                   {"Service Timed Out", "The service behind {{host}} took too long to answer. Try again in a moment."},
}

// Normalize fills the defaults and drops unknown modes.
func Normalize(p models.ErrorPage) models.ErrorPage {
	if !models.ErrorPageModes[p.Mode] {
		p.Mode = "default"
	}
	p.Title = strings.TrimSpace(p.Title)
	p.Message = strings.TrimSpace(p.Message)
	p.RedirectURL = strings.TrimSpace(p.RedirectURL)
	p.Path = strings.TrimSpace(p.Path)
	if d, ok := Defaults[p.Code]; ok {
		if p.Title == "" {
			p.Title = d[0]
		}
		if p.Message == "" {
			p.Message = d[1]
		}
	}
	return p
}

// statusOf is the HTTP status a page answers with (404 for unknown hosts).
func statusOf(code string) int {
	if n, err := strconv.Atoi(code); err == nil {
		return n
	}
	return http.StatusNotFound
}

// Source is the page text with its {{tokens}} still in it: the built-in page for mode
// "page", the admin's HTML otherwise.
func Source(p models.ErrorPage, mode string) string {
	if mode == "html" {
		if strings.TrimSpace(p.HTML) != "" {
			return p.HTML
		}
	}
	return builtIn
}

// expand replaces every known {{token}} by fill(var); unknown tokens stay as text.
// title and message are expanded first (they may hold tokens themselves) and escaped.
func expand(src string, p models.ErrorPage, fill func(v Var, status int) string) string {
	status := statusOf(p.Code)
	var walk func(s string, depth int) string
	walk = func(s string, depth int) string {
		return tokenRe.ReplaceAllStringFunc(s, func(m string) string {
			name := tokenRe.FindStringSubmatch(m)[1]
			switch name {
			case "title", "message":
				if depth > 0 {
					return ""
				}
				t := p.Title
				if name == "message" {
					t = p.Message
				}
				return walk(html.EscapeString(t), depth+1)
			case "status":
				return strconv.Itoa(status)
			case "status_text":
				return html.EscapeString(http.StatusText(status))
			}
			for _, v := range Vars {
				if v.Name == name && v.action != "" {
					return fill(v, status)
				}
			}
			return m
		})
	}
	return walk(src, 0)
}

// ForCaddy turns the page into a body for Caddy's templates handler (delimiters Open and
// Close): tokens become template actions, and nothing else can.
func ForCaddy(p models.ErrorPage, mode string) string {
	src := strings.ReplaceAll(Source(p, mode), Open, "[ %")
	safe := func(s string) string { return strings.ReplaceAll(s, Open, "[ %") }
	p.Title, p.Message = safe(p.Title), safe(p.Message)
	return expand(src, p, func(v Var, _ int) string { return Open + " " + v.action + " " + Close })
}

// Preview fills the tokens with sample values.
func Preview(p models.ErrorPage, mode string) string {
	return expand(Source(p, mode), p, func(v Var, _ int) string { return html.EscapeString(v.Sample) })
}

// builtIn is CMDdy's own page: self-contained, light or dark with the visitor's system.
const builtIn = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{{status}} {{title}}</title>
<style>:root{color-scheme:light dark;--bg:#f5f6f8;--card:#fff;--text:#1d2430;--muted:#5d6878;--line:#dfe3e8}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171c23;--text:#e6e9ee;--muted:#98a2ae;--line:#262d36}}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text)}
main{max-width:520px;margin:24px;padding:36px 32px;background:var(--card);border:1px solid var(--line);border-radius:14px;text-align:center}
.code{font-size:3rem;font-weight:700;letter-spacing:.04em;margin:0;color:var(--muted)}h1{font-size:1.4rem;margin:8px 0 12px}p{color:var(--muted);line-height:1.5;margin:0}
footer{margin-top:24px;font-size:.75rem;color:var(--muted)}</style></head>
<body><main><p class="code">{{status}}</p><h1>{{title}}</h1><p>{{message}}</p><footer>{{host}} · {{time}}</footer></main></body></html>`
