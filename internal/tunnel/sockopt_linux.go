package tunnel

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// tuneSocket sets TCP_USER_TIMEOUT on the SSH connection, so the kernel gives up on a
// link that stopped acknowledging data after d instead of retrying for many minutes.
func tuneSocket(d time.Duration) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		_ = c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(d.Milliseconds()))
		})
		return serr
	}
}

const userTimeoutSupported = true
