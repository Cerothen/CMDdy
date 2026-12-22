//go:build unix

package portagent

import (
	"io/fs"
	"os"
	"syscall"
)

// keepOwner gives path the owner and group of the file old describes.
func keepOwner(path string, old fs.FileInfo) error {
	st, ok := old.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid()) {
		return nil
	}
	return os.Lchown(path, int(st.Uid), int(st.Gid))
}
