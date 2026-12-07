package caddyfile

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

// Protected folders and Caddy's admin API.
//
// CMDdy's data folder holds the database, secret.key, config.yaml and Caddy's certificate
// storage (private keys). Caddy runs as the same account, so a site folder there (or one
// that contains it) would publish them, and an upstream pointing at the admin API would let
// anyone reconfigure Caddy. Hosts, routes and custom code may not reference either.

var protectMu sync.Mutex

// AddProtectedPath marks another folder or file that sites must never serve (for example
// the folder of config.yaml or a database kept outside the data folder).
func (g *Generator) AddProtectedPath(paths ...string) {
	protectMu.Lock()
	defer protectMu.Unlock()
	for _, p := range paths {
		if strings.TrimSpace(p) != "" {
			g.protected = append(g.protected, p)
		}
	}
}

func (g *Generator) protectedPaths() []string {
	protectMu.Lock()
	out := append([]string{g.dataDir}, g.protected...)
	protectMu.Unlock()
	if gs, err := g.db.GetGlobalSettings(); err == nil && gs != nil {
		out = append(out, g.StoragePath(gs))
	}
	if sock := adminSocket(g.adminAPI); sock != "" {
		out = append(out, sock)
	}
	return out
}

var filePlaceholderRe = regexp.MustCompile(`\{file\.([^}]*)\}`)

var driveRe = regexp.MustCompile(`^[A-Za-z]:[/\\]`)

// isAbsPath accepts Unix and Windows absolute paths on every OS (a configuration can be
// moved between systems).
func isAbsPath(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || driveRe.MatchString(p)
}

var slashDriveRe = regexp.MustCompile(`^[/\\][A-Za-z]:[/\\]`)

// socketPath drops the slash in front of a Windows drive ("unix//C:/x" gives "/C:/x").
func socketPath(p string) string {
	if slashDriveRe.MatchString(p) {
		return p[1:]
	}
	return p
}

// canonPath cleans a path, resolves symlinks where it exists, and uses forward slashes
// (lower case on Windows and macOS, whose file systems ignore case).
func canonPath(p string) string {
	p = filepath.Clean(filepath.FromSlash(p))
	// On Windows a path like \x has no drive: Abs puts it on the current drive.
	if !filepath.IsAbs(p) && (runtime.GOOS == "windows" || !isAbsPath(filepath.ToSlash(p))) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	// Resolve the longest existing prefix so a link anywhere on the path is followed.
	rest := ""
	for cur := p; ; {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			p = filepath.Join(r, rest)
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
	s := filepath.ToSlash(p)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		s = strings.ToLower(s)
	}
	return s
}

// overlaps reports whether a is b, inside b, or contains b.
func overlaps(a, b string) bool {
	within := func(x, y string) bool {
		return x == y || strings.HasPrefix(x, strings.TrimSuffix(y, "/")+"/")
	}
	return within(a, b) || within(b, a)
}

// protectedHit returns the protected path that p touches, or "".
func (g *Generator) protectedHit(p string) string {
	if !isAbsPath(p) {
		return ""
	}
	cp := canonPath(p)
	// On Windows a path without a drive (\x) is on whichever drive Caddy starts on, so
	// compare it with the protected paths on every drive.
	noDrive := runtime.GOOS == "windows" && !driveRe.MatchString(p) && !strings.HasPrefix(p, `\\\\`) && !strings.HasPrefix(p, "//")
	strip := func(x string) string {
		if noDrive && len(x) >= 2 && x[1] == ':' {
			return x[2:]
		}
		return x
	}
	for _, pp := range g.protectedPaths() {
		if overlaps(strip(cp), strip(canonPath(pp))) {
			return pp
		}
	}
	return ""
}

// CheckSiteFolder checks a static site folder: it must be an absolute path that neither
// lies in nor contains CMDdy's data folder (or another protected path). Caddy placeholders
// ({...}) are allowed after a fixed folder.
func (g *Generator) CheckSiteFolder(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return fmt.Errorf("enter the site folder to serve")
	}
	fixed := dir
	if i := strings.Index(fixed, "{"); i >= 0 {
		fixed = fixed[:i]
	}
	if !isAbsPath(fixed) {
		return fmt.Errorf("site folder %q must be a full path (for example /var/www/site)", dir)
	}
	for _, seg := range strings.FieldsFunc(dir, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("site folder %q may not contain ..", dir)
		}
	}
	if g.protectedHit(fixed) != "" {
		return fmt.Errorf("site folder %q would publish CMDdy's data folder (database, keys and certificates); choose another folder", dir)
	}
	return nil
}

func isLoopbackName(h string) bool {
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

// adminHostPort is the admin API's TCP address ("" for a Unix socket).
func (g *Generator) adminHostPort() (string, string) {
	if adminSocket(g.adminAPI) != "" || g.adminAPI == "" {
		return "", ""
	}
	u, err := url.Parse(g.adminAPI)
	if err != nil || u.Host == "" {
		return "", ""
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		return u.Hostname(), "80"
	}
	return h, p
}

// CheckUpstream refuses an upstream that is Caddy's own admin API (a Unix socket or file
// path that is protected, or the admin port on this machine).
func (g *Generator) CheckUpstream(hostport, defPort string) error {
	v := strings.TrimSpace(hostport)
	if v == "" {
		return nil
	}
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	low := strings.ToLower(v)
	if strings.HasPrefix(low, "unix/") || strings.HasPrefix(low, "unix:") || strings.HasPrefix(low, "unix+h2c/") {
		p := socketPath(v[strings.IndexAny(v, "/:")+1:])
		if hit := g.protectedHit(p); hit != "" || !isAbsPath(p) {
			return fmt.Errorf("upstream %q is a socket in CMDdy's data folder (Caddy's admin API); it can't be proxied", hostport)
		}
		return nil
	}
	ah, ap := g.adminHostPort()
	if ap == "" {
		return nil
	}
	h, p, err := net.SplitHostPort(v)
	if err != nil {
		h, p = v, strings.TrimSpace(defPort)
	}
	if p == ap && (isLoopbackName(h) || strings.EqualFold(strings.Trim(h, "[]"), strings.Trim(ah, "[]"))) {
		return fmt.Errorf("upstream %q is Caddy's admin API; it can't be proxied", hostport)
	}
	return nil
}

// CheckCodeRefs checks custom Caddyfile code for references to protected paths and to the
// admin API (a site folder, file, socket or proxy target there).
func (g *Generator) CheckCodeRefs(code string) error {
	if strings.TrimSpace(code) == "" {
		return nil
	}
	norm := strings.ReplaceAll(code, `\`, "/")
	cmp := norm
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		cmp = strings.ToLower(cmp)
	}
	for _, pp := range g.protectedPaths() {
		forms := []string{canonPath(pp)}
		if c := filepath.ToSlash(filepath.Clean(pp)); isAbsPath(c) {
			forms = append(forms, c)
		}
		for _, form := range forms {
			if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
				form = strings.ToLower(form)
			}
			if len(form) > 1 && containsPath(cmp, strings.TrimSuffix(form, "/")) {
				return fmt.Errorf("custom code may not reference CMDdy's data folder (%s): it holds the database, keys and certificates", pp)
			}
		}
	}
	// {file.PATH} reads a file at request time; a relative path is resolved in Caddy's
	// working folder, which is inside the data folder.
	for _, m := range filePlaceholderRe.FindAllStringSubmatch(norm, -1) {
		if !isAbsPath(m[1]) {
			return fmt.Errorf("custom code: {file.%s} must use a full path outside CMDdy's data folder", m[1])
		}
	}
	toks, _, _ := caddyTokens(code)
	for i, t := range toks {
		// "root [matcher] <folder>": a folder that contains the data folder publishes it too.
		if t == "root" {
			for _, a := range toks[i+1 : min(i+3, len(toks))] {
				a = strings.Trim(a, "\"`")
				if isAbsPath(a) {
					if hit := g.protectedHit(a); hit != "" {
						return fmt.Errorf("custom code: root %s would publish CMDdy's data folder", a)
					}
				}
			}
		}
		t = strings.Trim(t, "\"`")
		if strings.ContainsAny(t, " \t{}") {
			continue
		}
		if err := g.CheckUpstream(t, ""); err != nil {
			return fmt.Errorf("custom code: %v", err)
		}
	}
	return nil
}

// containsPath reports whether text names path p (or something inside it): p followed by
// the end, a slash or a character that can't be part of a file name in Caddyfile text.
func containsPath(text, p string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], p)
		if j < 0 {
			return false
		}
		end := i + j + len(p)
		if end == len(text) || strings.ContainsRune("/ \t\r\n\"`'}{;,)", rune(text[end])) {
			return true
		}
		i += j + 1
	}
}
