//go:build linux || freebsd || darwin

package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// rootUID is the owner the helper's directories must have (changed by tests).
var rootUID = uint32(0)

// checkDir makes sure p is a real directory (not a symlink), owned by root and not
// writable by everyone.
func checkDir(p string) error {
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", p)
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != rootUID {
		return fmt.Errorf("%s is not owned by root", p)
	}
	if st.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("%s is writable by everyone", p)
	}
	return nil
}

// HelperReady reports whether the package's update helper is installed: its spool
// directory exists, is owned by root and this process can create files in it.
func HelperReady(dir string) bool {
	return checkDir(dir) == nil && writable(dir) == nil
}

// RequestUpdate asks the root helper to install tag (CMDdy's side). The request is
// written to a temporary file and renamed into place, so the helper never reads half of it.
func RequestUpdate(dir, tag string) error {
	if !Valid(tag) {
		return fmt.Errorf("%q is not a release tag", tag)
	}
	f, err := os.CreateTemp(dir, ".request-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.WriteString(tag + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o640)
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, requestName))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// TakeRequest reads and removes the update request in dir (the root helper's side) and
// returns the requested release tag. The spool is writable by the cmddy account, so the
// request is opened without following symlinks, must be a small regular file with a
// single link, and is removed before it is used, so a bad request never runs twice.
func TakeRequest(dir string) (string, error) {
	if err := checkDir(dir); err != nil {
		return "", fmt.Errorf("update spool: %v", err)
	}
	p := filepath.Join(dir, requestName)
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return "", ErrNoRequest
		}
		_ = os.Remove(p)
		return "", fmt.Errorf("update request: %v", err)
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	st, err := f.Stat()
	_ = os.Remove(p)
	if err != nil {
		return "", fmt.Errorf("update request: %v", err)
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("update request: not a regular file")
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok && uint64(s.Nlink) != 1 {
		return "", errors.New("update request: the file has other links")
	}
	if st.Size() > maxRequest {
		return "", errors.New("update request: too large")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRequest+1))
	if err != nil {
		return "", fmt.Errorf("update request: %v", err)
	}
	if len(b) > maxRequest {
		return "", errors.New("update request: too large")
	}
	tag := strings.TrimSpace(string(b))
	if !Valid(tag) {
		return "", errors.New("update request: not a release tag")
	}
	return tag, nil
}

// prepareStatusDir creates dir (root only, readable by all) and checks it.
func prepareStatusDir(dir string) error {
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return checkDir(dir)
}

// WriteStatus records the helper's progress in dir (the root helper's side).
func WriteStatus(dir string, s HelperStatus) error {
	if err := prepareStatusDir(dir); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".status-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o644)
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, statusName))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// ErrHelperBusy means another helper run holds the lock.
var ErrHelperBusy = errors.New("another update is being installed")

// LockHelper takes the helper's lock in dir so runs never overlap (cron starts one every
// minute). It returns the function that releases it.
func LockHelper(dir string) (func(), error) {
	if err := prepareStatusDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrHelperBusy
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
