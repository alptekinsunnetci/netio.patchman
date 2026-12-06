package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netio.patchman/internal/brand"
	"netio.patchman/internal/config"
	"netio.patchman/internal/i18n"
	"netio.patchman/internal/scanner"
	"netio.patchman/internal/version"
)

// defaultOSVArchiveURL is where OSV publishes one all.zip per ecosystem.
const defaultOSVArchiveURL = "https://osv-vulnerabilities.storage.googleapis.com"

// defaultOfflineEcosystems are the OSV ecosystems the scanner can query:
// the supported distributions and the application ecosystems.
var defaultOfflineEcosystems = []string{
	"AlmaLinux", "Alpine", "Debian", "Mageia", "openEuler", "openSUSE", "Red Hat", "Rocky Linux", "SUSE", "Ubuntu",
	"crates.io", "Go", "Maven", "npm", "NuGet", "Packagist", "PyPI", "RubyGems",
}

// offlineSources are the download addresses (PATCHMAN_OSV_ARCHIVE_URL,
// PATCHMAN_KEV_URL, PATCHMAN_EPSS_URL override them).
type offlineSources struct {
	OSV, KEV, EPSS string
}

func offlineSourcesFromEnv() offlineSources {
	get := func(key, def string) string {
		if v := strings.TrimSpace(os.Getenv(brand.EnvPrefix + key)); v != "" && !strings.EqualFold(v, "off") {
			return v
		}
		return def
	}
	return offlineSources{
		OSV:  strings.TrimRight(get("OSV_ARCHIVE_URL", defaultOSVArchiveURL), "/"),
		KEV:  get("KEV_URL", config.DefaultKEVURL),
		EPSS: get("EPSS_URL", config.DefaultEPSSURL),
	}
}

// offlineDownload fetches the data for offline mode into dir: one OSV
// archive per ecosystem (osv/<ecosystem>/all.zip), the KEV catalog and the
// EPSS file. The folder's contents go into <data>/offline on the server.
func offlineDownload(ctx context.Context, l i18n.Localizer, dir, ecosystems string, src offlineSources) int {
	if dir == "" {
		fmt.Fprintln(os.Stderr, l.T("cli.offline.out_required"))
		return 2
	}
	ecos := defaultOfflineEcosystems
	if strings.TrimSpace(ecosystems) != "" {
		ecos = nil
		for _, e := range strings.Split(ecosystems, ",") {
			if e = strings.TrimSpace(e); e != "" && !strings.ContainsAny(e, `/\`) && e != "." && e != ".." {
				ecos = append(ecos, e)
			}
		}
	}
	client := &http.Client{Timeout: 30 * time.Minute}
	type file struct{ url, path string }
	var files []file
	for _, e := range ecos {
		files = append(files, file{src.OSV + "/" + url.PathEscape(e) + "/all.zip", filepath.Join(dir, "osv", e, "all.zip")})
	}
	files = append(files, file{src.KEV, filepath.Join(dir, scanner.OfflineKEVFile)}, file{src.EPSS, filepath.Join(dir, scanner.OfflineEPSSFile)})
	failed := 0
	for _, f := range files {
		rel, _ := filepath.Rel(dir, f.path)
		n, err := download(ctx, client, f.url, f.path)
		if err != nil {
			failed++
			fmt.Fprintln(os.Stderr, l.T("cli.offline.failed", "file", filepath.ToSlash(rel), "error", err.Error()))
			continue
		}
		fmt.Println(l.T("cli.offline.downloaded", "file", filepath.ToSlash(rel), "size", n>>20))
	}
	if failed > 0 {
		return 1
	}
	fmt.Println(l.T("cli.offline.done", "dir", dir))
	return 0
}

// download writes url to path through a temporary file.
func download(ctx context.Context, client *http.Client, u, path string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", brand.ServerUserAgent(version.Version))
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".download-*")
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(tmp, resp.Body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return 0, err
	}
	return n, nil
}
