package models

import "strings"

// IsFillerPath reports requests that browsers (and apps) make on their own on most page
// loads, whether or not the site has them: favicons, touch icons, web app manifests,
// robots.txt, browser config files and /.well-known probes. Missing ones (404) are not
// treated as site errors.
func IsFillerPath(uri string) bool {
	p := uri
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = strings.ToLower(p)
	if strings.HasPrefix(p, "/.well-known/") {
		return true
	}
	// Only the last path segment matters for icons and manifests (apps under a prefix ask for them too).
	name := p
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		name = p[i+1:]
	}
	switch name {
	case "favicon.ico", "favicon.png", "favicon.svg", "manifest.json", "site.webmanifest", "manifest.webmanifest",
		"browserconfig.xml", "robots.txt", "safari-pinned-tab.svg", "sw.js", "service-worker.js", "humans.txt",
		"crossdomain.xml", "ads.txt", "app-ads.txt", "sitemap.xml":
		return true
	}
	for _, pre := range []string{"favicon-", "apple-touch-icon", "android-chrome-", "mstile-"} {
		if strings.HasPrefix(name, pre) && (strings.HasSuffix(name, ".png") || strings.HasSuffix(name, ".ico") || strings.HasSuffix(name, ".svg")) {
			return true
		}
	}
	return false
}
