// Package geoip downloads and reads the GeoIP databases of the caddy-maxmind-geolocation plugin.
package geoip

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/safehttp"
)

// Sources of databases in MaxMind's MMDB format.
const (
	SourceDBIP    = "dbip"    // DB-IP Lite: free, no account, CC BY 4.0, updated monthly
	SourceMaxMind = "maxmind" // MaxMind GeoLite2: free account + license key
)

// Editions of a database: what it knows about an address.
const (
	EditionCountry = "country"
	// EditionCity also knows the province or state; a much larger file. MaxMind only: DB-IP's
	// free City file names provinces but has no ISO codes, which the filters match on.
	EditionCity = "city"
)

// Base URLs (variables so tests can point them at a local server).
var (
	DBIPURL        = "https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz"
	MaxMindURL     = "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz"
	MaxMindCityURL = "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz"
	client         = safehttp.Client(5 * time.Minute)
)

// Result describes a downloaded database.
type Result struct {
	Path   string `json:"path"`
	Source string `json:"source"`
	Size   int64  `json:"size"`
	URL    string `json:"url"`
}

// FileName is the file a source's edition is saved as inside <data>/geoip.
func FileName(source, edition string) string {
	switch {
	case source == SourceMaxMind && edition == EditionCity:
		return "GeoLite2-City.mmdb"
	case source == SourceMaxMind:
		return "GeoLite2-Country.mmdb"
	}
	return "dbip-country-lite.mmdb"
}

// SourceOf names the source and edition a database file was downloaded from, by its file
// name, or "" for a file CMDdy did not download (which it can't refresh).
func SourceOf(path string) (source, edition string) {
	for _, x := range [][2]string{{SourceMaxMind, EditionCountry}, {SourceMaxMind, EditionCity}, {SourceDBIP, EditionCountry}} {
		if filepath.Base(path) == FileName(x[0], x[1]) {
			return x[0], x[1]
		}
	}
	return "", ""
}

// Download fetches a source's database (edition "" = country) into dir and returns where it was saved.
func Download(ctx context.Context, source, edition, dir, accountID, licenseKey string) (Result, error) {
	maxMindURL := MaxMindURL
	switch edition {
	case EditionCountry, "":
	case EditionCity:
		if source != SourceMaxMind {
			return Result{}, fmt.Errorf("the free DB-IP City database has no province codes; use MaxMind GeoLite2 City")
		}
		maxMindURL = MaxMindCityURL
	default:
		return Result{}, fmt.Errorf("unknown edition %q", edition)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Result{}, err
	}
	dest := filepath.Join(dir, FileName(source, edition))
	switch source {
	case SourceDBIP, "":
		now := time.Now().UTC()
		var lastErr error
		// The file for the new month appears a little after the 1st, so fall back a month.
		for _, t := range []time.Time{now, now.AddDate(0, -1, 0)} {
			url := fmt.Sprintf(DBIPURL, t.Format("2006-01"))
			body, err := get(ctx, url, "", "")
			if err != nil {
				lastErr = err
				continue
			}
			n, err := writeGunzip(body, dest)
			body.Close()
			if err != nil {
				return Result{}, err
			}
			return Result{Path: dest, Source: SourceDBIP, Size: n, URL: url}, nil
		}
		return Result{}, lastErr
	case SourceMaxMind:
		if strings.TrimSpace(accountID) == "" || strings.TrimSpace(licenseKey) == "" {
			return Result{}, fmt.Errorf("a MaxMind account ID and license key are needed (free at maxmind.com)")
		}
		id, key := strings.TrimSpace(accountID), strings.TrimSpace(licenseKey)
		body, err := get(ctx, maxMindURL, id, key)
		if err != nil {
			if strings.Contains(err.Error(), "HTTP 401") {
				// Show what was sent (never the whole key) so a wrong or autofilled value is easy to spot.
				return Result{}, fmt.Errorf("%w (sent account ID %q and a %d-character key ending %q)", err, id, len(key), keyTail(key))
			}
			return Result{}, err
		}
		defer body.Close()
		n, err := writeMMDBFromTarGz(body, dest)
		if err != nil {
			return Result{}, err
		}
		return Result{Path: dest, Source: SourceMaxMind, Size: n, URL: maxMindURL}, nil
	}
	return Result{}, fmt.Errorf("unknown source %q", source)
}

// keyTail is the last 4 characters of a key (less for short keys).
func keyTail(k string) string {
	if len(k) <= 8 {
		return ""
	}
	return k[len(k)-4:]
}

func get(ctx context.Context, url, user, pass string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	req.Header.Set("User-Agent", "cmddy")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := serverMessage(resp.Body)
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return nil, fmt.Errorf("download refused (HTTP 401%s): check the numeric account ID and the license key; a new key can take a few minutes to activate", msg)
		case http.StatusForbidden:
			return nil, fmt.Errorf("download refused (HTTP 403%s): the account may not have GeoLite2 access or has hit its daily download limit", msg)
		}
		return nil, fmt.Errorf("download %s: HTTP %d%s", url, resp.StatusCode, msg)
	}
	return resp.Body, nil
}

// serverMessage returns the first line of a short plain-text error body as ": text".
func serverMessage(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 512))
	line := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	if line == "" || strings.HasPrefix(line, "<") || strings.HasPrefix(line, "{") {
		return ""
	}
	if len(line) > 160 {
		line = line[:160]
	}
	return ": " + line
}

// writeAtomic writes r to dest via a temp file so a failed download never replaces a good database.
func writeAtomic(r io.Reader, dest string) (int64, error) {
	tmp := dest + ".download"
	f, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n < 1024 {
		err = fmt.Errorf("downloaded file is too small (%d bytes)", n)
	}
	if err == nil {
		err = checkMMDB(tmp)
	}
	if err != nil {
		os.Remove(tmp)
		return 0, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return 0, err
	}
	return n, nil
}

// checkMMDB looks for the metadata marker every MaxMind DB file ends with.
func checkMMDB(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, _ := f.Stat()
	size := st.Size()
	tail := int64(128 * 1024)
	if size < tail {
		tail = size
	}
	buf := make([]byte, tail)
	if _, err := f.ReadAt(buf, size-tail); err != nil && err != io.EOF {
		return err
	}
	if !strings.Contains(string(buf), "\xab\xcd\xefMaxMind.com") {
		return fmt.Errorf("downloaded file is not a MaxMind-format (.mmdb) database")
	}
	return nil
}

func writeGunzip(r io.Reader, dest string) (int64, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("unpack: %w", err)
	}
	defer gz.Close()
	return writeAtomic(gz, dest)
}

func writeMMDBFromTarGz(r io.Reader, dest string) (int64, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("unpack: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return 0, fmt.Errorf("no .mmdb file in the download")
		}
		if err != nil {
			return 0, err
		}
		if strings.HasSuffix(hdr.Name, ".mmdb") {
			return writeAtomic(tr, dest)
		}
	}
}
