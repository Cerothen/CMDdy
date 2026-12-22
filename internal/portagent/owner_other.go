//go:build !unix

package portagent

import "io/fs"

// keepOwner does nothing: a new file gets its folder's permissions.
func keepOwner(string, fs.FileInfo) error { return nil }
