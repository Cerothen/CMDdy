package caddyfile

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Shared snippets: blocks that would otherwise be repeated in many site blocks are
// defined once at the top of the Caddyfile and imported where they apply. An import is
// spliced in at its own place, so the order of the checks is unchanged.
const (
	snipPage503      = "cmddy_page_503"       // args: directory, file, Retry-After seconds
	snipErrorPages   = "cmddy_error_pages"    // custom status pages (inside handle_errors)
	snipErrorPagesCS = "cmddy_error_pages_cs" // the same, leaving CrowdSec bans to abort
	snipWAF          = "cmddy_waf"            // args: engine, paranoia, threshold, host id
)

// hostRulesSnippet names the snippet holding a host's access rules when several of its
// handle blocks (routes that inherit them, and the host's own) need them. Its only
// argument is the suffix that keeps each copy's matcher names apart.
func hostRulesSnippet(id int64) string { return fmt.Sprintf("cmddy_h%d_rules", id) }

// snippetSafe: Caddy runs every token of an imported snippet through its placeholder
// replacer, which drops the backslash of \{ and \}. Text holding either stays inline.
func snippetSafe(s string) bool {
	return !strings.Contains(s, `\{`) && !strings.Contains(s, `\}`) && !strings.Contains(s, "{args[")
}

func importPage503(dir, file, retry string) string {
	return "import " + snipPage503 + " " + quoteIfNeeded(nativePath(dir)) + " " + quoteIfNeeded(file) + " " + retry
}

func page503Def() string {
	return "(" + snipPage503 + ") {\n" +
		"\troot * {args[0]}\n" +
		"\trewrite * /{args[1]}\n" +
		"\theader Cache-Control \"no-store\"\n" +
		"\theader Retry-After \"{args[2]}\"\n" +
		"\tfile_server {\n\t\tstatus 503\n\t}\n" +
		"}\n"
}

func errorPagesName(csAbort bool) string {
	if csAbort {
		return snipErrorPagesCS
	}
	return snipErrorPages
}

func errorPagesDef(pages []models.ErrorPage, csAbort bool) string {
	var b strings.Builder
	b.WriteString("(" + errorPagesName(csAbort) + ") {\n")
	writeErrorPages(&b, pages, csAbort, "\t")
	b.WriteString("}\n")
	return b.String()
}

func wafDef() string {
	return "(" + snipWAF + ") {\n" + wafRoute("\t", "{args[0]}", "{args[1]}", "{args[2]}", "{args[3]}", nil, nil, nil) + "}\n"
}

// hostRulesDef renders the snippet of a host's access rules, or "" when they can't be
// shared (nothing to share, or text Caddy's import would change).
func (g *Generator) hostRulesDef(host *models.Host) string {
	hl := hostLabel(host)
	pre, err := g.accessPre(host, host, nil, hl, hl, "\t")
	if err != nil {
		return ""
	}
	text, _ := stripSrc(pre, "")
	if strings.TrimSpace(text) == "" || !snippetSafe(text) {
		return ""
	}
	text = scoped(useErrorPages(text, g.activeErrorPages()), "{args[0]}", false)
	return "(" + hostRulesSnippet(host.ID) + ") {\n" + strings.TrimRight(text, "\n") + "\n}\n"
}

// hostSnippetDefs returns the definitions a rendered host block imports from its own
// snippets (written just before the block).
func (g *Generator) hostSnippetDefs(host *models.Host, block string) string {
	if !importRe(hostRulesSnippet(host.ID)).MatchString(block) {
		return ""
	}
	return g.hostRulesDef(host) + "\n"
}

var sharedImportRe = regexp.MustCompile(`(?m)^\s*import (cmddy_(?:page_503|error_pages|error_pages_cs|waf))(?:\s|$)`)

func importRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^\s*import ` + regexp.QuoteMeta(name) + `(?:\s|$)`)
}

// sharedSnippetDefs returns the definitions of the shared snippets that body imports,
// to be written before it.
func (g *Generator) sharedSnippetDefs(body string) string {
	used := map[string]bool{}
	for _, m := range sharedImportRe.FindAllStringSubmatch(body, -1) {
		used[m[1]] = true
	}
	var b strings.Builder
	if used[snipPage503] {
		b.WriteString(page503Def() + "\n")
	}
	if used[snipErrorPages] || used[snipErrorPagesCS] {
		pages := g.activeErrorPages()
		if used[snipErrorPages] {
			b.WriteString(errorPagesDef(pages, false) + "\n")
		}
		if used[snipErrorPagesCS] {
			b.WriteString(errorPagesDef(pages, true) + "\n")
		}
	}
	if used[snipWAF] {
		b.WriteString(wafDef() + "\n")
	}
	return b.String()
}
