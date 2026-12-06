package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"netio.patchman/internal/i18n"
	"netio.patchman/internal/scanner"
)

func TestOfflineDownload(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		switch r.URL.EscapedPath() {
		case "/osv/Debian/all.zip", "/osv/Red%20Hat/all.zip", "/kev.json", "/epss.csv.gz":
			_, _ = w.Write([]byte("data:" + r.URL.Path))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	l := i18n.MustLoad().Localizer(i18n.DefaultLocale)
	src := offlineSources{OSV: srv.URL + "/osv", KEV: srv.URL + "/kev.json", EPSS: srv.URL + "/epss.csv.gz"}
	ctx := context.Background()

	if code := offlineDownload(ctx, l, "", "", src); code != 2 {
		t.Errorf("missing -out: exit %d", code)
	}
	dir := filepath.Join(t.TempDir(), "offline")
	if code := offlineDownload(ctx, l, dir, " Debian, Red Hat ,../x,", src); code != 0 {
		t.Fatalf("download: exit %d (requests %v)", code, paths)
	}
	for file, want := range map[string]string{
		filepath.Join("osv", "Debian", "all.zip"):  "data:/osv/Debian/all.zip",
		filepath.Join("osv", "Red Hat", "all.zip"): "data:/osv/Red Hat/all.zip",
		scanner.OfflineKEVFile:                     "data:/kev.json",
		scanner.OfflineEPSSFile:                    "data:/epss.csv.gz",
	} {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || string(b) != want {
			t.Errorf("%s: %q %v", file, b, err)
		}
	}
	if len(paths) != 4 {
		t.Errorf("requests: %v", paths)
	}

	// A missing archive fails the run but keeps the files that did download.
	if code := offlineDownload(ctx, l, dir, "npm", src); code != 1 {
		t.Errorf("missing archive: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "osv", "npm", "all.zip")); !os.IsNotExist(err) {
		t.Errorf("failed download left a file: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "osv", "npm")); len(entries) != 0 {
		t.Errorf("temporary files left: %v", entries)
	}
}
