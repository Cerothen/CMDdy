package plugins

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
)

// The Go checksum database and its public key (the same one the go command trusts).
const (
	sumdbName = "sum.golang.org"
	sumdbKey  = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
	sumdbURL  = "https://sum.golang.org"
)

// memOps is an in-memory sumdb.ClientOps: every lookup starts from the signed
// tree head and checks the record's inclusion proof, as `go get` does.
type memOps struct {
	mu     sync.Mutex
	cfg    map[string][]byte
	cache  map[string][]byte
	client *http.Client
	secErr error
}

func (o *memOps) ReadRemote(path string) ([]byte, error) {
	resp, err := o.client.Get(sumdbURL + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s%s: HTTP %d", sumdbURL, path, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func (o *memOps) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(sumdbKey), nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.cfg[file], nil
}

func (o *memOps) WriteConfig(file string, old, new []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if string(o.cfg[file]) != string(old) {
		return sumdb.ErrWriteConflict
	}
	o.cfg[file] = new
	return nil
}

func (o *memOps) ReadCache(file string) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if b, ok := o.cache[file]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (o *memOps) WriteCache(file string, data []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cache[file] = data
}

func (o *memOps) Log(string) {}

func (o *memOps) SecurityError(msg string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.secErr = fmt.Errorf("checksum database security error: %s", msg)
}

// sumdbHash asks the Go checksum database for the h1: hash of module@version.
func sumdbHash(module, version string) (string, error) {
	ops := &memOps{cfg: map[string][]byte{}, cache: map[string][]byte{}, client: &http.Client{Timeout: 60 * time.Second}}
	lines, err := sumdb.NewClient(ops).Lookup(module, version)
	if ops.secErr != nil {
		return "", ops.secErr
	}
	if err != nil {
		return "", err
	}
	prefix := module + " " + version + " "
	for _, l := range lines {
		if strings.HasPrefix(l, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(l, prefix)), nil
		}
	}
	return "", fmt.Errorf("checksum database has no hash for %s@%s", module, version)
}

// verifyModuleZip checks a downloaded module zip against the Go checksum
// database, so a tampered download (or a GOPROXY serving something else) is
// refused before anything in it runs. GOSUMDB=off turns the check off, as it
// does for the go command.
func verifyModuleZip(log io.Writer, zipPath, module, version string) error {
	if strings.TrimSpace(os.Getenv("GOSUMDB")) == "off" {
		fmt.Fprintln(log, "GOSUMDB=off: skipping the checksum database check of the download.")
		return nil
	}
	got, err := dirhash.HashZip(zipPath, dirhash.Hash1)
	if err != nil {
		return fmt.Errorf("hash download: %w", err)
	}
	want, err := sumdbHash(module, version)
	if err != nil {
		return fmt.Errorf("could not check the download against %s (set GOSUMDB=off to skip): %w", sumdbName, err)
	}
	if got != want {
		return fmt.Errorf("download of %s@%s does not match the Go checksum database (got %s, want %s); not installed", module, version, got, want)
	}
	fmt.Fprintf(log, "Checksum verified against %s (%s)\n", sumdbName, got)
	return nil
}
