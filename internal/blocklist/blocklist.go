// Package blocklist downloads public IP lists (for example https://iplists.firehol.org/)
// used as sources in IP access lists, keeps a local copy and refreshes it. A refresh only
// replaces the cached copy when the new download succeeds and contains addresses, so a
// failed or empty download never changes the active list.
package blocklist

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// MaxBytes caps a download (the largest FireHOL lists are a few MB).
const MaxBytes = 64 << 20

// DefaultRefresh is how often a list is downloaded again when its rule sets no interval.
const DefaultRefresh = 24 * time.Hour

// Status is what is known about one source URL.
type Status struct {
	URL         string    `json:"url"`
	Entries     int       `json:"entries"`      // addresses / ranges in the cached copy
	FetchedAt   time.Time `json:"fetched_at"`   // last successful download
	CheckedAt   time.Time `json:"checked_at"`   // last attempt
	LastError   string    `json:"last_error"`   // error of the last attempt ("" = it worked)
	Cached      bool      `json:"cached"`       // a cached copy exists and is in use
	ContentHash string    `json:"content_hash"` // of the cached addresses
}

// Cache keeps downloaded lists in Dir.
type Cache struct {
	Dir    string
	Client *http.Client
	mu     sync.Mutex
}

// New returns the cache of a data directory.
func New(dataDir string) *Cache {
	return &Cache{Dir: Dir(dataDir), Client: &http.Client{Timeout: 2 * time.Minute}}
}

// Dir is the cache folder inside a data directory.
func Dir(dataDir string) string { return filepath.Join(dataDir, "blocklists") }

// FileFor is the cached address file for a URL (one address or CIDR per line).
func FileFor(dataDir, rawURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawURL)))
	return filepath.Join(Dir(dataDir), hex.EncodeToString(sum[:12])+".txt")
}

func (c *Cache) file(u string) string { return FileFor(filepath.Dir(c.Dir), u) }
func (c *Cache) meta(u string) string { return strings.TrimSuffix(c.file(u), ".txt") + ".json" }

// ValidURL checks that a source is an http(s) URL.
func ValidURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q is not an http:// or https:// URL", raw)
	}
	if strings.ContainsAny(raw, " \t\r\n\"{}") {
		return fmt.Errorf("%q contains characters that are not allowed in a URL", raw)
	}
	return nil
}

// Parse extracts IP addresses and CIDR ranges from a list. Comments (# or ;) and anything
// that is not an address are ignored, so netset, ipset and plain text lists all work.
func Parse(r io.Reader) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		for _, tok := range strings.Fields(strings.ReplaceAll(line, ",", " ")) {
			if !isIPOrCIDR(tok) || seen[tok] {
				continue
			}
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out, sc.Err()
}

func isIPOrCIDR(v string) bool {
	if net.ParseIP(v) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(v)
	return err == nil
}

// Get returns the stored status of a URL.
func (c *Cache) Get(u string) Status {
	st := Status{URL: u}
	if data, err := os.ReadFile(c.meta(u)); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	st.URL = u
	_, err := os.Stat(c.file(u))
	st.Cached = err == nil
	return st
}

func (c *Cache) saveMeta(st Status) {
	data, _ := json.MarshalIndent(st, "", "  ")
	_ = writeAtomic(c.meta(st.URL), data)
}

// Due reports whether a URL should be downloaded again.
func (c *Cache) Due(u string, every time.Duration, now time.Time) bool {
	if every <= 0 {
		every = DefaultRefresh
	}
	st := c.Get(u)
	if !st.Cached {
		// Retry a failing first download every 15 minutes, not every check.
		return st.CheckedAt.IsZero() || now.Sub(st.CheckedAt) >= 15*time.Minute
	}
	return now.Sub(st.FetchedAt) >= every
}

// Refresh downloads a URL. The cached copy is only replaced when the download worked and
// holds at least one address. changed reports whether the addresses differ from before.
func (c *Cache) Refresh(ctx context.Context, u string) (st Status, changed bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st = c.Get(u)
	st.CheckedAt = time.Now().UTC()
	defer func() {
		if err != nil {
			st.LastError = err.Error()
		} else {
			st.LastError = ""
		}
		c.saveMeta(st)
		st.Cached = fileExists(c.file(u))
	}()
	if err = ValidURL(u); err != nil {
		return st, false, err
	}
	ips, err := c.download(ctx, u)
	if err != nil {
		return st, false, err
	}
	if len(ips) == 0 {
		return st, false, errors.New("the download has no IP addresses or ranges; keeping the previous copy")
	}
	body := []byte("# " + u + "\n" + strings.Join(ips, "\n") + "\n")
	sum := sha256.Sum256(body[bytes.IndexByte(body, '\n')+1:])
	hash := hex.EncodeToString(sum[:])
	changed = hash != st.ContentHash || !fileExists(c.file(u))
	if changed {
		if err = writeAtomic(c.file(u), body); err != nil {
			return st, false, err
		}
	}
	st.Entries, st.ContentHash, st.FetchedAt = len(ips), hash, st.CheckedAt
	return st, changed, nil
}

func (c *Cache) download(ctx context.Context, u string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CMDdy-blocklist/1")
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	lr := &io.LimitedReader{R: resp.Body, N: MaxBytes + 1}
	ips, err := Parse(lr)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("the list is larger than %d MB", MaxBytes>>20)
	}
	return ips, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// writeAtomic writes through a temp file and a rename, so readers never see half a file.
func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
