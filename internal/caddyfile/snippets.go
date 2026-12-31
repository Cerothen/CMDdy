package caddyfile

import (
	"fmt"
	"regexp"
	"strconv"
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
	snipFail2Ban        = "cmddy_fail2ban"          // args: matcher, ban file
	snipFail2BanWL      = "cmddy_fail2ban_wl"       // args: matcher, ban file, whitelisted addresses
	snipFail2BanRanges  = "cmddy_fail2ban_ranges"   // args: matcher, banned CIDR ranges
	snipCrowdSec        = "cmddy_crowdsec"          // no args: the CrowdSec bouncer for every client
	snipCrowdSecWL      = "cmddy_crowdsec_wl"       // args: matcher, whitelisted addresses
	snipAppSec          = "cmddy_appsec"            // no args: CrowdSec AppSec for every client
	snipAppSecWL        = "cmddy_appsec_wl"         // args: matcher, whitelisted addresses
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

// fail2banDefs define the fail2ban checks: drop (or refuse) clients in a ban file, with
// or without a whitelist, and clients in banned CIDR ranges. The response follows the
// global fail2ban response, and becomes an error when that code has a custom page.
func (g *Generator) fail2banDefs() map[string]string {
	_, ts := g.threatSettings()
	tail := "\tlog_append {args[0]} <cmddy_block fail2ban\n" +
		"\t" + denyDirective(models.BlockResponse(ts.Fail2BanResponse, "abort"), "{args[0]}") + "\n}\n"
	pages := g.activeErrorPages()
	return map[string]string{
		snipFail2Ban: useErrorPages("("+snipFail2Ban+") {\n"+
			"\t# fail2ban: drop clients listed in the ban file\n"+
			"\t{args[0]} fail2ban {args[1]}\n"+tail, pages),
		snipFail2BanWL: useErrorPages("("+snipFail2BanWL+") {\n"+
			"\t# fail2ban: drop clients listed in the ban file (whitelisted addresses are never dropped)\n"+
			"\t{args[0]} {\n\t\tfail2ban {args[1]}\n\t\tnot remote_ip {args[2:]}\n\t}\n"+tail, pages),
		snipFail2BanRanges: useErrorPages("("+snipFail2BanRanges+") {\n"+
			"\t# fail2ban: drop clients in banned CIDR ranges\n"+
			"\t{args[0]} remote_ip {args[1:]}\n"+tail, pages),
	}
}

// crowdSecDefs define the CrowdSec bouncer and AppSec, for every client or all but the whitelisted ones.
func crowdSecDefs() map[string]string {
	return map[string]string{
		snipCrowdSec: "(" + snipCrowdSec + ") {\n" +
			"\t# CrowdSec bouncer: block clients with a CrowdSec ban decision\n" +
			"\tlog_append cmddy_crowdsec on\n\tcrowdsec\n}\n",
		snipCrowdSecWL: "(" + snipCrowdSecWL + ") {\n" +
			"\t# CrowdSec bouncer: block clients with a CrowdSec ban decision (whitelisted addresses pass)\n" +
			"\t{args[0]} not remote_ip {args[1:]}\n\tlog_append {args[0]} cmddy_crowdsec on\n\tcrowdsec {args[0]}\n}\n",
		snipAppSec: "(" + snipAppSec + ") {\n" +
			"\t# CrowdSec AppSec: CrowdSec's web firewall inspects the request\n" +
			"\tlog_append cmddy_appsec {http.vars.crowdsec.module}\n\tappsec\n}\n",
		snipAppSecWL: "(" + snipAppSecWL + ") {\n" +
			"\t# CrowdSec AppSec: CrowdSec's web firewall inspects the request (whitelisted addresses pass)\n" +
			"\t{args[0]} not remote_ip {args[1:]}\n\tlog_append {args[0]} cmddy_appsec {http.vars.crowdsec.module}\n\tappsec {args[0]}\n}\n",
	}
}

// threatSnippetOrder is the order the fail2ban and CrowdSec snippets are defined in.
var threatSnippetOrder = []string{snipFail2Ban, snipFail2BanWL, snipFail2BanRanges, snipCrowdSec, snipCrowdSecWL, snipAppSec, snipAppSecWL}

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

var sharedImportRe = regexp.MustCompile(`(?m)^\s*import (cmddy_(?:page_503|maint_page|maint_page_bypass|down_page|geoip|error_pages|error_pages_cs|waf|fail2ban|fail2ban_wl|fail2ban_ranges|crowdsec|crowdsec_wl|appsec|appsec_wl))(?:\s|$)`)

// accessListUseRe finds the shared IP access lists a body uses (see accessListDef).
var accessListUseRe = regexp.MustCompile(`(?m)^\s*(?:invoke|import) cmddy_acl_(\d+)$`)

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
	var threatDefs map[string]string
	for _, n := range threatSnippetOrder {
		if !used[n] {
			continue
		}
		if threatDefs == nil {
			threatDefs = g.fail2banDefs()
			for k, v := range crowdSecDefs() {
				threatDefs[k] = v
			}
		}
		b.WriteString(threatDefs[n] + "\n")
	}
	lists := map[int64]bool{}
	for _, m := range accessListUseRe.FindAllStringSubmatch(body, -1) {
		id, err := strconv.ParseInt(m[1], 10, 64)
		if err == nil && !lists[id] {
			lists[id] = true
			b.WriteString(g.accessListDef(id) + "\n")
		}
	}
	return b.String()
}

var (
	expandDefRe    = regexp.MustCompile(`(?ms)^(?:# Basic auth group: [^\n]*\n)?&?\(((?:cmddy|basicauth)_[A-Za-z0-9_]+)\) \{\n(.*?)^\}\n\n?`)
	expandImportRe = regexp.MustCompile(`(?m)^([ \t]*)(?:import|invoke) ((?:cmddy|basicauth)_[A-Za-z0-9_]+)((?:[ \t]+[^\n]*)?)$`)
	expandArgRe    = regexp.MustCompile(`\{args\[(\d+)(:?)\]\}`)
)

// ExpandSnippets writes the snippets and named routes CMDdy generates (shared checks, a
// host's access rules, IP access lists, basic auth groups) out in place, the way Caddy's
// import splices them in, and drops their definitions: the same rules, readable without
// jumping around.
// Snippets from custom code are left as they are.
func ExpandSnippets(src string) string {
	defs := map[string]string{}
	src = expandDefRe.ReplaceAllStringFunc(src, func(m string) string {
		sm := expandDefRe.FindStringSubmatch(m)
		defs[sm[1]] = sm[2]
		return ""
	})
	for range 5 { // snippets import other snippets
		changed := false
		src = expandImportRe.ReplaceAllStringFunc(src, func(m string) string {
			sm := expandImportRe.FindStringSubmatch(m)
			body, ok := defs[sm[2]]
			if !ok {
				return m
			}
			changed = true
			body = fillSnippetArgs(body, splitArgs(sm[3]))
			var out []string
			for _, l := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
				if l == "" {
					out = append(out, "")
					continue
				}
				out = append(out, sm[1]+strings.TrimPrefix(l, "\t"))
			}
			return strings.Join(out, "\n")
		})
		if !changed {
			break
		}
	}
	return src
}

// splitArgs splits an import's arguments into tokens, keeping quoted ones whole.
func splitArgs(s string) []string {
	var out []string
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		end := strings.IndexAny(s, " \t")
		if s[0] == '"' || s[0] == '`' {
			end = -1
			for i := 1; i < len(s); i++ {
				if s[i] == s[0] && (s[0] == '`' || s[i-1] != '\\') {
					end = i + 1
					break
				}
			}
		}
		if end < 0 {
			end = len(s)
		}
		out = append(out, s[:end])
		s = s[end:]
	}
	return out
}

// fillSnippetArgs replaces {args[N]} and {args[N:]} with the import's tokens. Inside a
// quoted string the value goes in without its own quotes.
func fillSnippetArgs(body string, args []string) string {
	var b strings.Builder
	last := 0
	for _, m := range expandArgRe.FindAllStringSubmatchIndex(body, -1) {
		b.WriteString(body[last:m[0]])
		last = m[1]
		n, _ := strconv.Atoi(body[m[2]:m[3]])
		var vals []string
		if body[m[4]:m[5]] == ":" {
			if n < len(args) {
				vals = args[n:]
			}
		} else if n < len(args) {
			vals = []string{args[n]}
		}
		inQuotes := m[0] > 0 && body[m[0]-1] == '"'
		for i, v := range vals {
			if i > 0 {
				b.WriteString(" ")
			}
			if inQuotes {
				v = unquoteSnippetArg(v)
			}
			b.WriteString(v)
		}
	}
	b.WriteString(body[last:])
	return b.String()
}

func unquoteSnippetArg(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '`') && v[len(v)-1] == v[0] {
		if u, err := strconv.Unquote(v); err == nil {
			return u
		}
		return v[1 : len(v)-1]
	}
	return v
}
