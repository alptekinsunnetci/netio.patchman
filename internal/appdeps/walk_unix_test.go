//go:build linux || darwin

package appdeps

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO named like a lock file is never opened (opening it would block) and
// openRegular does not follow a symbolic link.
func TestScanIrregularFiles(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "yarn.lock"), 0o644); err != nil {
		t.Skip(err)
	}
	write(t, filepath.Join(root, "real", "Gemfile.lock"), "GEM\n  specs:\n    rake (13.1.0)\n")
	if err := os.Symlink(filepath.Join(root, "real", "Gemfile.lock"), filepath.Join(root, "Gemfile.lock")); err != nil {
		t.Fatal(err)
	}
	if f, err := openRegular(filepath.Join(root, "Gemfile.lock")); err == nil {
		f.Close()
		t.Error("openRegular followed a symbolic link")
	}
	if f, err := openRegular(filepath.Join(root, "yarn.lock")); err == nil {
		fi, _ := f.Stat()
		f.Close()
		if fi.Mode().IsRegular() {
			t.Error("FIFO reported as a regular file")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, problems := Scan(ctx, Options{Roots: []string{root}})
	if len(got) != 1 || got[0].Path != filepath.Join(root, "real", "Gemfile.lock") || len(problems) != 0 {
		t.Errorf("got %+v, problems %q", got, problems)
	}
}
