//go:build unix

package appdeps

import (
	"io/fs"
	"os"
	"syscall"
)

// deviceOf returns the device of a file, to keep a walk on one file system.
func deviceOf(fi fs.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return uint64(st.Dev), true
}

// virtualDir reports the kernel's virtual trees, never walked.
func virtualDir(path string) bool {
	switch path {
	case "/proc", "/sys", "/dev", "/run":
		return true
	}
	return false
}

// openRegular opens a file for reading without following a symbolic link in
// the last path element and without blocking on a FIFO; callers check that
// the result is a regular file.
func openRegular(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
