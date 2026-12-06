// Package updater checks GitHub for newer CMDdy releases and, where the install allows
// it, replaces the running executable with the release built for this OS and
// architecture after checking it against the release's SHA256SUMS.
package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultAPI lists the releases of the official repository.
const DefaultAPI = "https://api.github.com/repos/Cerothen/CMDdy/releases?per_page=30"

// Release is one published GitHub release.
type Release struct {
	Tag        string    `json:"tag"`
	Name       string    `json:"name"`
	URL        string    `json:"url"`
	Notes      string    `json:"notes"`
	Prerelease bool      `json:"prerelease"`
	Published  time.Time `json:"published"`
	Assets     []Asset   `json:"-"`
}

// Asset is one file attached to a release.
type Asset struct {
	Name string
	URL  string
	Size int64
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	HTMLURL     string    `json:"html_url"`
	Body        string    `json:"body"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

// FetchReleases reads the published (non-draft) releases from the GitHub API at url.
func FetchReleases(ctx context.Context, c *http.Client, url, userAgent string) ([]Release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var in []ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&in); err != nil {
		return nil, fmt.Errorf("reading the release list: %v", err)
	}
	out := make([]Release, 0, len(in))
	for _, g := range in {
		if g.Draft {
			continue
		}
		r := Release{Tag: g.TagName, Name: g.Name, URL: g.HTMLURL, Notes: g.Body, Prerelease: g.Prerelease, Published: g.PublishedAt}
		for _, a := range g.Assets {
			r.Assets = append(r.Assets, Asset{Name: a.Name, URL: a.URL, Size: a.Size})
		}
		out = append(out, r)
	}
	return out, nil
}

// Newest returns the highest-versioned release, leaving out pre-releases unless
// includePre is set and releases whose tag isn't a version. nil when there is none.
func Newest(rels []Release, includePre bool) *Release {
	var best *Release
	for i := range rels {
		r := &rels[i]
		if _, ok := parseVersion(r.Tag); !ok {
			continue
		}
		if !includePre && (r.Prerelease || strings.Contains(r.Tag, "-")) {
			continue
		}
		if best == nil || Compare(r.Tag, best.Tag) > 0 {
			best = r
		}
	}
	return best
}

type version struct {
	core [4]int
	pre  []string
}

// parseVersion reads date versions (v2026.12.01.0512, YYYY.MM.DD.HHmm) and the older
// semantic versions (v0.1.0 or 0.1.0-beta.4). Build metadata after "+" is ignored. Both
// compare numerically part by part, so every date version is newer than any v0.x release.
func parseVersion(s string) (version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	s, _, _ = strings.Cut(s, "+")
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 && len(parts) != 4 {
		return version{}, false
	}
	var v version
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" || strings.ContainsAny(p, "+-") {
			return version{}, false
		}
		v.core[i] = n
	}
	if hasPre {
		if pre == "" {
			return version{}, false
		}
		v.pre = strings.Split(pre, ".")
	}
	return v, true
}

// Valid reports whether s is a version CMDdy can compare (not a "dev" build).
func Valid(s string) bool {
	_, ok := parseVersion(s)
	return ok
}

// Compare orders two versions: -1, 0 or 1. Numeric parts compare in order (a missing
// fourth part counts as 0); a pre-release suffix sorts before the plain version
// (1.0.0-beta.2 < 1.0.0). Unparsable versions sort first.
func Compare(a, b string) int {
	va, okA := parseVersion(a)
	vb, okB := parseVersion(b)
	switch {
	case !okA && !okB:
		return 0
	case !okA:
		return -1
	case !okB:
		return 1
	}
	for i := range va.core {
		if c := cmpInt(va.core[i], vb.core[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(va.pre) == 0 && len(vb.pre) == 0:
		return 0
	case len(va.pre) == 0:
		return 1
	case len(vb.pre) == 0:
		return -1
	}
	for i := 0; i < len(va.pre) && i < len(vb.pre); i++ {
		x, y := va.pre[i], vb.pre[i]
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		var c int
		switch {
		case ex == nil && ey == nil:
			c = cmpInt(nx, ny)
		case ex == nil:
			c = -1 // numeric identifiers sort before alphanumeric ones
		case ey == nil:
			c = 1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return cmpInt(len(va.pre), len(vb.pre))
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ArchiveName is the release archive that holds the executable for goos/goarch
// (as named by the release workflow).
func ArchiveName(ver, goos, goarch string) string {
	ver = strings.TrimPrefix(ver, "v")
	if goos == "windows" {
		return fmt.Sprintf("cmddy-%s-%s-%s.zip", ver, goos, goarch)
	}
	return fmt.Sprintf("cmddy-%s-%s-%s.tar.gz", ver, goos, goarch)
}

// Asset returns the release file with this name.
func (r *Release) Asset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return Asset{}, false
}
