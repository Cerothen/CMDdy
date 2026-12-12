package caddyfile

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Cerothen/CMDdy/internal/errpages"
	"github.com/Cerothen/CMDdy/internal/models"
)

// activeErrorPages returns the customised status pages (mode other than "default").
func (g *Generator) activeErrorPages() []models.ErrorPage {
	stored, err := g.db.GetErrorPages()
	if err != nil {
		return nil
	}
	var out []models.ErrorPage
	for _, code := range models.ErrorPageCodes {
		p, ok := stored[code]
		if !ok {
			continue
		}
		p = errpages.Normalize(p)
		if p.Mode == "redirect" && p.RedirectURL == "" {
			continue
		}
		if p.Mode != "default" {
			p.Path = g.diskPageFile(p, p.Mode)
			out = append(out, p)
		}
	}
	return out
}

// blockRespondRe matches CMDdy's own plain-text refusals ("Forbidden" 403 and the like).
var blockRespondRe = regexp.MustCompile(`^(\s*)respond +((?:@\S+|\{args\[\d+\]\}) +)?"(Unauthorized|Forbidden|Not Found)" (401|403|404)$`)

// useErrorPages turns a site's plain refusals into Caddy errors for the codes that have a
// custom page, so the site's handle_errors serves the page (respond never reaches it).
func useErrorPages(site string, pages []models.ErrorPage) string {
	if len(pages) == 0 {
		return site
	}
	codes := map[string]bool{}
	for _, p := range pages {
		codes[p.Code] = true
	}
	lines := strings.Split(site, "\n")
	for i, l := range lines {
		if m := blockRespondRe.FindStringSubmatch(l); m != nil && codes[m[4]] {
			matcher := strings.TrimSpace(m[2])
			if matcher != "" {
				matcher += " "
			}
			lines[i] = m[1] + "error " + matcher + `"` + m[3] + `" ` + m[4]
		}
	}
	return strings.Join(lines, "\n")
}

// writeTemplatedPage writes a templates handler and the page as a quoted response body
// (host blocks may not hold heredocs, see checkHostText).
func writeTemplatedPage(buf *strings.Builder, in, body, status string) {
	buf.WriteString(in + "templates {\n" + in + "\tmime text/html\n" + in + "\tbetween " + errpages.Open + " " + errpages.Close + "\n" + in + "}\n")
	buf.WriteString(in + "header Content-Type \"text/html; charset=utf-8\"\n")
	buf.WriteString(in + "header Cache-Control \"no-store\"\n")
	body = strings.TrimRight(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	buf.WriteString(in + "respond " + strconvQuote(body) + " " + status + "\n")
}

// writeErrorPages writes the handle_errors routes of the custom status pages. With a
// CrowdSec "close the connection" response, its bans keep closing the connection.
func writeErrorPages(buf *strings.Builder, pages []models.ErrorPage, csAbort bool, in string) {
	in2 := in + "\t"
	for _, p := range pages {
		name := "@cmddy_page_" + p.Code
		cond := "expression `{err.status_code} == " + p.Code + "`"
		if csAbort {
			buf.WriteString(in + name + " {\n" + in2 + cond + "\n" + in2 + "not vars crowdsec.remediation ban captcha\n" + in + "}\n")
		} else {
			buf.WriteString(in + name + " " + cond + "\n")
		}
		buf.WriteString(in + "handle " + name + " {\n")
		if p.Mode == "redirect" {
			buf.WriteString(in2 + "redir " + quoteIfNeeded(p.RedirectURL) + " 302\n")
		} else if p.Path != "" {
			writeDiskPage(buf, in2, p.Path, p.Code)
		} else {
			writeTemplatedPage(buf, in2, errpages.ForCaddy(p, p.Mode), p.Code)
		}
		buf.WriteString(in + "}\n")
	}
}

// unknownHostPage is the unknown hosts page with its stored title and message.
func (g *Generator) unknownHostPage(gs *models.GlobalSettings) models.ErrorPage {
	p := models.ErrorPage{Code: models.ErrorPageUnknown, HTML: gs.UnknownHostHTML}
	if stored, err := g.db.GetErrorPages(); err == nil {
		if s, ok := stored[models.ErrorPageUnknown]; ok {
			p.Title, p.Message, p.Path = s.Title, s.Message, s.Path
		}
	}
	return errpages.Normalize(p)
}

// ErrorPageDir is the folder of the on-disk Custom HTML pages that have no path of their own.
func (g *Generator) ErrorPageDir() string { return filepath.Join(g.dataDir, "error-pages") }

// diskPageFile returns the file Caddy serves a Custom HTML page from, or "" when the page
// is written into the Caddyfile (other modes, or pages stored in the Caddyfile). A missing
// file is created from the page's HTML (its variables as template actions); an existing
// one is never overwritten, so edits made on disk stay.
func (g *Generator) diskPageFile(p models.ErrorPage, mode string) string {
	if mode != "html" || g.db.GetErrorPageStorage() != models.ErrorPageStorageDisk {
		return ""
	}
	file := strings.TrimSpace(p.Path)
	if file == "" {
		file = filepath.Join(g.ErrorPageDir(), p.Code+".html")
	}
	if g.CheckErrorPagePath(file) != nil {
		return ""
	}
	if _, err := os.Stat(file); os.IsNotExist(err) {
		if os.MkdirAll(filepath.Dir(file), 0o755) == nil {
			_ = os.WriteFile(file, []byte(errpages.ForCaddy(p, mode)), 0o644)
		}
	}
	return file
}

// errorPageFileRe limits an on-disk page's file name (it becomes a rewrite target).
var errorPageFileRe = regexp.MustCompile(`(?i)^[a-z0-9._-]+\.html?$`)

// CheckErrorPagePath checks the file of an on-disk Custom HTML page ("" = the default
// file). It must be a full path to an .html or .htm file that is not in a protected folder
// (CMDdy's data folder, other than its error pages folder).
func (g *Generator) CheckErrorPagePath(file string) error {
	file = strings.TrimSpace(file)
	if file == "" {
		return nil
	}
	if !isAbsPath(file) {
		return fmt.Errorf("error page file %q must be a full path (for example /var/www/errors/403.html)", file)
	}
	if strings.ContainsAny(file, "{}\"`\r\n") {
		return fmt.Errorf("error page file %q may not contain braces, quotes or line breaks", file)
	}
	for _, seg := range strings.FieldsFunc(file, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("error page file %q may not contain ..", file)
		}
	}
	if !errorPageFileRe.MatchString(file[strings.LastIndexAny(file, `/\`)+1:]) {
		return fmt.Errorf("error page file %q must be an .html or .htm file named with letters, digits, dots, dashes or underscores", file)
	}
	if canonPath(filepath.Dir(filepath.FromSlash(file))) == canonPath(g.ErrorPageDir()) {
		return nil
	}
	if g.protectedHit(file) != "" {
		return fmt.Errorf("error page file %q is in CMDdy's data folder; leave it empty for the default file or choose another folder", file)
	}
	return nil
}

// writeDiskPage serves an on-disk page: Caddy reads the file on every request and runs
// it through its templates handler, so edits show without an apply.
func writeDiskPage(buf *strings.Builder, in, file, status string) {
	file = filepath.FromSlash(file)
	buf.WriteString(in + "root * " + quoteIfNeeded(filepath.Dir(file)) + "\n")
	buf.WriteString(in + "rewrite * /" + filepath.Base(file) + "\n")
	buf.WriteString(in + "templates {\n" + in + "\tmime text/html\n" + in + "\tbetween " + errpages.Open + " " + errpages.Close + "\n" + in + "}\n")
	buf.WriteString(in + "header Content-Type \"text/html; charset=utf-8\"\n")
	buf.WriteString(in + "header Cache-Control \"no-store\"\n")
	buf.WriteString(in + "file_server {\n" + in + "\tstatus " + status + "\n" + in + "}\n")
}
