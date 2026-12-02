//go:build linux || darwin || freebsd

package sysinfo

import "golang.org/x/sys/unix"

// diskUsage returns the total, free and available (to unprivileged users) bytes of
// the filesystem holding path.
func diskUsage(path string) (total, free, avail uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0, 0, err
	}
	bs := uint64(st.Bsize)
	a := int64(st.Bavail) // signed on FreeBSD (reserved space can make it negative)
	if a < 0 {
		a = 0
	}
	return uint64(st.Blocks) * bs, uint64(st.Bfree) * bs, uint64(a) * bs, nil
}
