package plugins

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/Cerothen/CMDdy/internal/buildmem"
	"github.com/Cerothen/CMDdy/internal/models"
)

const caddyModulePath = "github.com/caddyserver/caddy/v2"

// BuildError says in plain words why a Caddy build failed.
type BuildError struct {
	Reason string
	Lines  []string // the log lines it comes from
}

func (e *BuildError) Error() string { return e.Reason }

// pluginLabels are the Build Center's names of the plugins, by module path.
var pluginLabels = map[string]string{
	"github.com/mholt/caddy-l4":                        "caddy-l4",
	"github.com/porech/caddy-maxmind-geolocation":      "MaxMind GeoIP",
	"github.com/javex/caddy-fail2ban":                  "fail2ban",
	"github.com/hslatman/caddy-crowdsec-bouncer":       "CrowdSec",
	"github.com/greenpau/caddy-security":               "caddy-security",
	"github.com/mholt/caddy-ratelimit":                 "caddy-ratelimit",
	"github.com/corazawaf/coraza-caddy/v2":             "Coraza WAF",
	"github.com/muety/caddy-remote-host":               "caddy-remote-host",
	"github.com/gr33nbl00d/caddy-revocation-validator": "Client certificate revocation",
}

// pluginLabel names the plugin with this module path or a package in it (the path itself
// when it isn't in the Build Center's list).
func pluginLabel(mod string) string {
	for p := strings.ToLower(mod); p != "." && p != "/"; p = path.Dir(p) {
		if l := pluginLabels[p]; l != "" {
			return l
		}
		for _, d := range models.DNSProviders {
			if strings.EqualFold(d.Module, p) {
				return d.Name + " DNS"
			}
		}
	}
	return mod
}

var (
	// compileErrRe is a compiler error in a downloaded module: module@version/file.go:1:2: message.
	compileErrRe = regexp.MustCompile(`^(?:.*[/\\]pkg[/\\]mod[/\\])?([^\s:]+?)@(v[^/\\\s]+)[/\\][^:]*\.go:\d+(?::\d+)?: (.+)$`)
	identRe      = regexp.MustCompile(`\b([a-z][a-z0-9_]*)\.[A-Z]`)
	missingRe    = regexp.MustCompile(`^go: (?:module )?([^\s:@]+\.[^\s:@]+/[^\s:@]+)(?:@([^\s:]+))?: .*(?:unknown revision|invalid version|no matching versions|404 Not Found|410 Gone|git ls-remote|executable file not found|does not contain package)`)
	importsRe    = regexp.MustCompile(`^\s+(\S+) imports$`)
	noPackageRe  = regexp.MustCompile(`(?:cannot find module providing package|no required module provides package) ([^\s;:]+)`)
	requiresRe   = regexp.MustCompile(`^go: (\S+)@(\S+) (?:indirectly )?requires (\S+)@(\S+), but (\S+) is requested`)
	xcaddyLogRe  = regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[(\w+)\] `)
)

// diagnoseBuild explains a failed build from its log, the module graph (`go mod graph`,
// "" = unknown) and the plugins it was made with. It returns nil when the log has no error.
func diagnoseBuild(log, graph string, modules []string, buildDir string) *BuildError {
	if i := strings.LastIndex(log, buildmem.LowMemMarker); i >= 0 {
		log = log[i:]
	}
	lines := strings.Split(strings.ReplaceAll(log, "\r", ""), "\n")
	find := func(subs ...string) []string {
		for _, l := range lines {
			low := strings.ToLower(l)
			for _, s := range subs {
				if strings.Contains(low, s) {
					return []string{strings.TrimSpace(l)}
				}
			}
		}
		return nil
	}

	if hit := find("no space left on device", "disk quota exceeded"); hit != nil {
		return &BuildError{"The disk is full. Free some space for " + buildDir + " and build again.", hit}
	}
	if e := diagnoseCompile(lines, parseModGraph(graph), modules); e != nil {
		return e
	}
	if hit := find("signal: killed", "out of memory", "cannot allocate memory"); hit != nil {
		return &BuildError{"The system ran out of memory. Close other programs or add swap space, then build again.", hit}
	}
	if hit := find("dial tcp", "no such host", "i/o timeout", "tls handshake timeout", "network is unreachable", "connection refused"); hit != nil {
		return &BuildError{"CMDdy could not reach the internet to download Caddy and its plugins. Check the connection, DNS and proxy of this machine, then build again.", hit}
	}
	importer := ""
	for _, l := range lines {
		if m := requiresRe.FindStringSubmatch(l); m != nil {
			return &BuildError{fmt.Sprintf("The plugin versions don't fit together: %s %s needs %s %s, but %s is set. Remove the version from the plugin and build again.",
				pluginLabel(m[1]), m[2], m[3], m[4], m[5]), []string{strings.TrimSpace(l)}}
		}
		if m := missingRe.FindStringSubmatch(l); m != nil {
			what := pluginLabel(m[1])
			if m[2] != "" && m[2] != "latest" && m[2] != "upgrade" {
				what += " " + m[2]
			}
			return &BuildError{what + " could not be downloaded: this plugin or version doesn't exist, or it isn't public. Check it in the Build Center.", []string{strings.TrimSpace(l)}}
		}
		if m := importsRe.FindStringSubmatch(l); m != nil && importer == "" && m[1] != "caddy" {
			importer = m[1]
		}
		if m := noPackageRe.FindStringSubmatch(l); m != nil {
			who := "A plugin"
			if importer != "" {
				who = pluginLabel(importer)
			}
			return &BuildError{fmt.Sprintf("%s can't be built: it needs %s, which was not found. Another version of the plugin may work.", who, m[1]), []string{strings.TrimSpace(l)}}
		}
	}
	return lastErrors(lines)
}

// lastErrors is the fallback: the last lines that aren't xcaddy's or go's progress.
func lastErrors(lines []string) *BuildError {
	var out []string
	for i := len(lines) - 1; i >= 0 && len(out) < 3; i-- {
		l := strings.TrimSpace(lines[i])
		if m := xcaddyLogRe.FindStringSubmatch(l); m != nil {
			if m[1] == "INFO" || strings.HasSuffix(l, "exit status 1") {
				if len(out) > 0 {
					break
				}
				continue
			}
		}
		if l == "" || strings.HasPrefix(l, "go: downloading ") || strings.HasPrefix(l, "go: added ") || strings.HasPrefix(l, "go: upgraded ") {
			continue
		}
		out = append([]string{l}, out...)
	}
	if len(out) == 0 {
		return nil
	}
	return &BuildError{out[len(out)-1], out}
}

// modGraph is what `go mod graph` prints: the requirements of each module@version, and the
// version of each module that the build uses (the highest one required).
type modGraph struct {
	deps     map[string][]string
	selected map[string]string
}

func parseModGraph(s string) modGraph {
	g := modGraph{map[string][]string{}, map[string]string{}}
	for _, l := range strings.Split(s, "\n") {
		from, to, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok {
			continue
		}
		g.deps[from] = append(g.deps[from], to)
		p, v, _ := strings.Cut(to, "@")
		if semver.Compare(v, g.selected[p]) > 0 {
			g.selected[p] = v
		}
	}
	return g
}

// reaches reports whether module mod, in the version the build uses, leads to a node that
// match accepts, without going through Caddy itself.
func (g modGraph) reaches(mod string, match func(node string) bool) bool {
	seen := map[string]bool{}
	todo := []string{mod + "@" + g.selected[mod]}
	for len(todo) > 0 {
		n := todo[0]
		todo = todo[1:]
		if seen[n] || (n != mod+"@"+g.selected[mod] && strings.HasPrefix(n, caddyModulePath+"@")) {
			continue
		}
		seen[n] = true
		if match(n) {
			return true
		}
		todo = append(todo, g.deps[n]...)
	}
	return false
}

// pluginsReaching lists the labels of the plugins whose modules reach a matching node.
func (g modGraph) pluginsReaching(modules []string, match func(node string) bool) []string {
	found := map[string]bool{}
	for _, m := range modules {
		p, _, _ := strings.Cut(strings.TrimSpace(m), "@")
		for p != "." && g.selected[p] == "" { // a plugin may be a package inside its module
			p = path.Dir(p)
		}
		if p != "." && g.reaches(p, match) {
			found[pluginLabel(p)] = true
		}
	}
	out := make([]string, 0, len(found))
	for l := range found {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// diagnoseCompile explains compiler errors in a plugin or in a library of it. The usual
// cause: another plugin needs a newer version of a library, and only one can be used.
func diagnoseCompile(lines []string, g modGraph, modules []string) *BuildError {
	var hits []string
	broken, brokenVer, idents := "", "", map[string]bool{}
	for _, l := range lines {
		m := compileErrRe.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		p, err := module.UnescapePath(filepath.ToSlash(m[1]))
		if err != nil {
			continue
		}
		if broken == "" {
			broken, brokenVer = p, m[2]
		}
		if p != broken {
			continue
		}
		if len(hits) < 3 {
			hits = append(hits, strings.TrimSpace(l))
		}
		for _, id := range identRe.FindAllStringSubmatch(m[3], -1) {
			idents[id[1]] = true
		}
	}
	if broken == "" {
		return nil
	}
	isBroken := func(n string) bool { return strings.HasPrefix(n, broken+"@") }
	users := g.pluginsReaching(modules, isBroken)

	// The library whose newer version broke it: named in the error, and used in a newer
	// version than the broken module asks for.
	lib, want, used := "", "", ""
	for _, d := range g.deps[broken+"@"+brokenVer] {
		p, v, _ := strings.Cut(d, "@")
		if idents[packageName(p)] && semver.Compare(g.selected[p], v) > 0 {
			lib, want, used = p, v, g.selected[p]
			break
		}
	}
	if lib == "" {
		return &BuildError{fmt.Sprintf("%s can't be built with the current versions of Caddy and the other plugins. Turn it off and build again, or set an older version of it.",
			joinNames(users, pluginLabel(broken))), hits}
	}
	isNewer := func(n string) bool { return n == lib+"@"+used }
	others := g.pluginsReaching(modules, isNewer)
	if only := without(users, others); len(only) > 0 {
		users = only
	}
	others = without(others, users)
	who := joinNames(users, pluginLabel(broken))
	switch {
	case len(others) > 0:
		return &BuildError{fmt.Sprintf("%s and %s can't be built together right now. %s needs %s %s, but %s was made for %s. Turn one of them off and build again.",
			who, joinNames(others, ""), joinNames(others, ""), packageName(lib), used, who, want), hits}
	case g.selected[caddyModulePath] != "" && g.reaches(caddyModulePath, isNewer):
		return &BuildError{fmt.Sprintf("%s doesn't work with Caddy %s yet: Caddy needs %s %s, but %s was made for %s. Turn it off and build again, or wait for an update of the plugin.",
			who, g.selected[caddyModulePath], packageName(lib), used, who, want), hits}
	}
	return &BuildError{fmt.Sprintf("%s can't be built: it was made for %s %s, but this build uses %s. Turn it off and build again, or wait for an update of the plugin.",
		who, packageName(lib), want, used), hits}
}

// packageName is the usual Go package name of a module: its last element without a version.
func packageName(mod string) string {
	if prefix, _, ok := module.SplitPathVersion(mod); ok {
		mod = prefix
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(path.Base(mod), "go-"), "-go"))
}

func without(list, drop []string) []string {
	var out []string
	for _, x := range list {
		keep := true
		for _, d := range drop {
			keep = keep && x != d
		}
		if keep {
			out = append(out, x)
		}
	}
	return out
}

func joinNames(names []string, fallback string) string {
	switch len(names) {
	case 0:
		return fallback
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// xcaddyDirs are the folders with xcaddy's generated Caddy module, newest first. BuildLive
// keeps them for the module graph and removes them itself.
func (m *Manager) xcaddyDirs() []string {
	dirs, _ := filepath.Glob(filepath.Join(m.BuildDir(), "tmp", "buildenv_*"))
	mod := func(d string) time.Time {
		if st, err := os.Stat(d); err == nil {
			return st.ModTime()
		}
		return time.Time{}
	}
	sort.Slice(dirs, func(i, j int) bool { return mod(dirs[i]).After(mod(dirs[j])) })
	return dirs
}

// moduleGraph runs `go mod graph` for the last build ("" when that isn't possible).
func (m *Manager) moduleGraph(goBin string, env []string) string {
	dirs := m.xcaddyDirs()
	if len(dirs) == 0 {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, goBin, "mod", "graph")
	c.Dir, c.Env = dirs[0], env
	out, err := c.Output()
	if err != nil {
		return ""
	}
	return string(out)
}
