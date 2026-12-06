//go:build !unix

package appdeps

import (
	"io/fs"
	"os"
)

// deviceOf is not available here: walks are not limited to one file system.
func deviceOf(fs.FileInfo) (uint64, bool) { return 0, false }

// virtualDir reports the kernel's virtual trees (none here).
func virtualDir(string) bool { return false }

// openRegular opens a file for reading; callers check that the result is a
// regular file.
func openRegular(path string) (*os.File, error) { return os.Open(path) }
