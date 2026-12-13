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
	snipPage503         = "cmddy_page_503"          // args: directory, file, Retry-After seconds
	snipMaintPage       = "cmddy_maint_page"        // args: matcher, directory, file
	snipMaintPageBypass = "cmddy_maint_page_bypass" // the same, then the bypass addresses
	snipGeoIP           = "cmddy_geoip"             // args: matcher, database, allow_countries or deny_countries, countries
	snipDownPage        = "cmddy_down_page"         // args: matcher, directory, file
	snipErrorPages      = "cmddy_error_pages"       // custom status pages (inside handle_errors)
	snipErrorPagesCS    = "cmddy_error_pages_cs"    // the same, leaving CrowdSec bans to abort
	snipWAF             = "cmddy_waf"               // args: engine, paranoia, threshold, host id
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

// importPageSwitch imports a page switch: the page is served (with 503) while its file
// exists. The matcher name is an argument so scoped copies of the access rules rename it.
func importPageSwitch(name, matcher, dir, file string, bypass []string) string {
	line := "import " + name + " " + matcher + " " + quoteIfNeeded(nativePath(dir)) + " " + quoteIfNeeded(file)
	for _, v := range bypass {
		line += " " + v
	}
	return line
}

// pageSwitchDef defines a page switch snippet: name, the event it logs, the Retry-After
// seconds, and whether the remaining arguments are addresses that skip the page.
func pageSwitchDef(name, comment, event, retry string, bypass bool) string {
	var b strings.Builder
	b.WriteString("(" + name + ") {\n")
	b.WriteString("\t# " + comment + "\n")
	if bypass {
		b.WriteString("\t{args[0]} {\n\t\tfile {\n\t\t\troot {args[1]}\n\t\t\ttry_files {args[2]}\n\t\t}\n\t\tnot remote_ip {args[3:]}\n\t}\n")
	} else {
		b.WriteString("\t{args[0]} file {\n\t\troot {args[1]}\n\t\ttry_files {args[2]}\n\t}\n")
	}
	b.WriteString("\tlog_append {args[0]} cmddy_event " + event + "\n")
	b.WriteString("\thandle {args[0]} {\n\t\timport " + snipPage503 + " {args[1]} {args[2]} " + retry + "\n\t}\n")
	b.WriteString("}\n")
	return b.String()
}

func pageSwitchDefs() map[string]string {
	const maint = "Maintenance page (switched on and off by CMDdy)"
	return map[string]string{
		snipMaintPage:       pageSwitchDef(snipMaintPage, maint, "maintenance", "600", false),
		snipMaintPageBypass: pageSwitchDef(snipMaintPageBypass, maint, "maintenance", "600", true),
		snipDownPage:        pageSwitchDef(snipDownPage, "Backend down page (shown by CMDdy's health check)", "outage", "30", false),
	}
}

// pageSwitchOrder is the order the page switch snippets are defined in.
var pageSwitchOrder = []string{snipMaintPage, snipMaintPageBypass, snipDownPage}

// geoIPDef defines the GeoIP country filter. Its refusal follows the global GeoIP
// response, and becomes an error when that code has a custom page.
func (g *Generator) geoIPDef() string {
	_, ts := g.threatSettings()
	def := "(" + snipGeoIP + ") {\n" +
		"\t# GeoIP country filter (LAN and loopback clients have no country and pass)\n" +
		"\t{args[0]} {\n\t\tnot maxmind_geolocation {\n\t\t\tdb_path {args[1]}\n\t\t\t{args[2]} {args[3:]}\n\t\t}\n" +
		"\t\tnot remote_ip private_ranges\n\t}\n" +
		"\tlog_append {args[0]} <cmddy_block geoip\n" +
		"\t" + denyDirective(models.BlockResponse(ts.GeoIPResponse, "403"), "{args[0]}") + "\n" +
		"}\n"
	return useErrorPages(def, g.activeErrorPages())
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

var sharedImportRe = regexp.MustCompile(`(?m)^\s*import (cmddy_(?:page_503|maint_page|maint_page_bypass|down_page|geoip|error_pages|error_pages_cs|waf))(?:\s|$)`)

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
	defs := pageSwitchDefs()
	for _, n := range pageSwitchOrder {
		if used[n] {
			used[snipPage503] = true // the page switches serve their page with it
		}
	}
	if used[snipPage503] {
		b.WriteString(page503Def() + "\n")
	}
	for _, n := range pageSwitchOrder {
		if used[n] {
			b.WriteString(defs[n] + "\n")
		}
	}
	if used[snipGeoIP] {
		b.WriteString(g.geoIPDef() + "\n")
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
