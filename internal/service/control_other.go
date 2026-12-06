//go:build !windows && !linux && !darwin && !freebsd

package service

import "fmt"

// Installed reports whether a CMDdy service exists (never on this system).
func Installed() bool { return false }

// Stop is not supported here.
func Stop() error { return fmt.Errorf("services are not supported on this system") }

// Start is not supported here.
func Start() error { return fmt.Errorf("services are not supported on this system") }
