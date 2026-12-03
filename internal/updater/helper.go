package updater

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Package installs that CMDdy can't run the package manager for (it runs as its own
// unprivileged account, with systemd's NoNewPrivileges) are handed to a root helper that
// the package ships: CMDdy writes the release tag to a request file in SpoolDir, which
// root owns and the cmddy group can write to. On Linux a systemd path unit
// (cmddy-update.path) starts cmddy-update.service; on FreeBSD / OPNsense a root cron job
// checks every minute. The helper ("cmddy --apply-update-request") downloads the release
// itself, checks it against the release's SHA256SUMS, checks it is the cmddy package,
// installs it and restarts the service. It reports back in StatusDir (root only).
var (
	SpoolDir  = "/var/spool/cmddy-update"
	StatusDir = defaultStatusDir()
)

func defaultStatusDir() string {
	if runtime.GOOS == "freebsd" {
		return "/var/db/cmddy-update"
	}
	return "/var/lib/cmddy-update"
}

const (
	requestName = "request"
	statusName  = "status.json"
	maxRequest  = 256
)

// Helper states.
const (
	HelperRunning = "running"
	HelperDone    = "done"
	HelperFailed  = "failed"
)

// HelperStatus is what the root helper last did.
type HelperStatus struct {
	Tag   string    `json:"tag"`
	State string    `json:"state"`
	Error string    `json:"error,omitempty"`
	At    time.Time `json:"at"`
}

// ErrNoRequest means the spool holds no update request.
var ErrNoRequest = errors.New("no update request")

// ReadStatus returns the helper's last report from dir.
func ReadStatus(dir string) (HelperStatus, error) {
	var s HelperStatus
	b, err := os.ReadFile(filepath.Join(dir, statusName))
	if err != nil {
		return s, err
	}
	if len(b) > 64<<10 {
		return s, errors.New("status file too large")
	}
	err = json.Unmarshal(b, &s)
	return s, err
}
