package caddyfile

import (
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
			out = append(out, p)
		}
	}
	return out
}

// blockRespondRe matches CMDdy's own plain-text refusals ("Forbidden" 403 and the like).
var blockRespondRe = regexp.MustCompile(`^(\s*)respond +(@\S+ +)?"(Unauthorized|Forbidden|Not Found)" (401|403|404)$`)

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

// writeTemplatedPage writes a templates handler and the page as a heredoc response.
func writeTemplatedPage(buf *strings.Builder, in, body, status string) {
	buf.WriteString(in + "templates {\n" + in + "\tmime text/html\n" + in + "\tbetween " + errpages.Open + " " + errpages.Close + "\n" + in + "}\n")
	buf.WriteString(in + "header Content-Type \"text/html; charset=utf-8\"\n")
	buf.WriteString(in + "header Cache-Control \"no-store\"\n")
	buf.WriteString(in + "respond <<CC_HTML_END\n")
	for _, l := range strings.Split(strings.TrimRight(strings.ReplaceAll(body, "\r\n", "\n"), "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "CC_HTML_END") {
			continue // would end the heredoc early
		}
		buf.WriteString(in + "\t" + l + "\n")
	}
	buf.WriteString(in + "\tCC_HTML_END " + status + "\n")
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
			p.Title, p.Message = s.Title, s.Message
		}
	}
	return errpages.Normalize(p)
}
