//go:build !linux

package tunnel

import (
	"syscall"
	"time"
)

// tuneSocket does nothing here: TCP_USER_TIMEOUT is Linux-only. TCP keep-alives (set
// on the dialer) still apply.
func tuneSocket(time.Duration) func(network, address string, c syscall.RawConn) error { return nil }

const userTimeoutSupported = false
