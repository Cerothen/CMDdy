//go:build !linux && !freebsd && !darwin

package updater

import "errors"

var errNoHelper = errors.New("the update helper is not supported on this system")

// HelperReady reports whether the package's update helper is installed (never here).
func HelperReady(string) bool { return false }

// RequestUpdate is not supported here.
func RequestUpdate(string, string) error { return errNoHelper }

// TakeRequest is not supported here.
func TakeRequest(string) (string, error) { return "", errNoHelper }

// WriteStatus is not supported here.
func WriteStatus(string, HelperStatus) error { return errNoHelper }

// ErrHelperBusy means another helper run holds the lock.
var ErrHelperBusy = errors.New("another update is being installed")

// LockHelper is not supported here.
func LockHelper(string) (func(), error) { return nil, errNoHelper }
