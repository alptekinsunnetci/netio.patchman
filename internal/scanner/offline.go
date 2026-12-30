package scanner

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"netio.patchman/internal/pkgver"
	"netio.patchman/internal/store"
)

// Offline mode (air-gapped installs, settings.System.Offline): the scanner
// matches against OSV ecosystem archives (the all.zip files of
// osv-vulnerabilities.storage.googleapis.com) dropped into
// <OfflineDir>/osv, and reads the KEV catalog and the EPSS file from
// OfflineDir. Archives are imported when they appear or change; nothing is
// requested from the network.

// Offline file names (as published by CISA and FIRST).
const (
	OfflineKEVFile  = "known_exploited_vulnerabilities.json"
	OfflineEPSSFile = "epss_scores-current.csv.gz"
	offlineBatch    = 500
)

// Settings rows remembering the imported KEV and EPSS files (size:mtime).
const (
	keyOfflineKEV  = "offline.kev_file"
	keyOfflineEPSS = "offline.epss_file"
)

// osvSource answers package queries and returns records: api.osv.dev or the
// imported offline data.
type osvSource interface {
	QueryBatch(ctx context.Context, keys []store.OSVQueryKey) ([][]store.OSVRef, error)
	GetRecord(ctx context.Context, id string) ([]byte, error)
}

// offline reports whether offline mode is on.
func (s *Scanner) offline() bool { return s.o.System != nil && s.o.System.Get().Offline }

// osvSource returns the source for the current configuration.
func (s *Scanner) osvSource() osvSource {
	if s.offline() {
		return offlineSource{st: s.o.Store}
	}
	osv, _ := s.sources()
	return osv
}

// indexName is a package name as the offline index keeps it.
func indexName(ecosystem, name string) string {
	switch base, _, _ := strings.Cut(ecosystem, ":"); base {
	case "PyPI":
		return NormalizePyPI(name)
	case "NuGet", "Packagist":
		return strings.ToLower(name)
	}
	return name
}

type offlineSource struct{ st *store.Store }

// offlineRecord is an imported record as the offline index stores it: the
// scanner's Record plus each affected package's explicit version list, which
// only the offline match reads (Record never decodes it). Its Affected
// shadows Record's, so Record's methods do not see the packages: use it only
// for Affects and storage; the scanner reads the stored JSON with ParseRecord.
type offlineRecord struct {
	Record
	Affected []offlineAffected `json:"affected,omitempty"`
}

type offlineAffected struct {
	affected
	Versions []string `json:"versions,omitempty"`
}

func parseOfflineRecord(data []byte) (offlineRecord, error) {
	var r offlineRecord
	err := json.Unmarshal(data, &r)
	for i := range r.Affected {
		r.Affected[i].compact()
	}
	r.DatabaseSpecific = r.DatabaseSpecific.compact()
	return r, err
}

// QueryBatch finds the imported records that name each package and keeps
// those whose ranges include its version. Each record is read and parsed
// once and dropped before the next one: kernel packages name thousands of
// records with long version lists.
func (o offlineSource) QueryBatch(ctx context.Context, keys []store.OSVQueryKey) ([][]store.OSVRef, error) {
	byEco := map[string][]string{}
	seen := map[[2]string]bool{}
	for _, k := range keys {
		n := indexName(k.Ecosystem, k.Name)
		if !seen[[2]string{k.Ecosystem, n}] {
			seen[[2]string{k.Ecosystem, n}] = true
			byEco[k.Ecosystem] = append(byEco[k.Ecosystem], n)
		}
	}
	ids := map[[2]string][]string{}
	for eco, names := range byEco {
		m, err := o.st.OfflineLookup(ctx, eco, names)
		if err != nil {
			return nil, err
		}
		for n, l := range m {
			ids[[2]string{eco, n}] = l
		}
	}
	// Record id -> the keys that name it, in first-seen order.
	var order []string
	keysOf := map[string][]int{}
	for i, k := range keys {
		for _, id := range ids[[2]string{k.Ecosystem, indexName(k.Ecosystem, k.Name)}] {
			if _, ok := keysOf[id]; !ok {
				order = append(order, id)
			}
			keysOf[id] = append(keysOf[id], i)
		}
	}
	out := make([][]store.OSVRef, len(keys))
	for _, id := range order {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_, data, err := o.st.OfflineRecord(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		rec, err := parseOfflineRecord(data)
		if err != nil || rec.Withdrawn != "" {
			continue
		}
		for _, i := range keysOf[id] {
			if k := keys[i]; rec.Affects(k.Ecosystem, k.Name, k.Version) {
				out[i] = append(out[i], store.OSVRef{ID: id, Modified: rec.Modified})
			}
		}
	}
	return out, nil
}

// GetRecord returns an imported record (ErrNotFound for others, such as the
// CVE records only api.osv.dev has).
func (o offlineSource) GetRecord(ctx context.Context, id string) ([]byte, error) {
	_, data, err := o.st.OfflineRecord(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	return data, err
}

// Affects reports whether a version of a package is affected: listed in
// versions, or inside an ECOSYSTEM or SEMVER range (OSV evaluation: events
// sorted by version, introduced opens, fixed and last_affected close).
// Ranges of ecosystems without a known version order are not evaluated.
func (r offlineRecord) Affects(ecosystem, name, version string) bool {
	for _, a := range r.Affected {
		if a.Package.Ecosystem != ecosystem || !SamePackage(ecosystem, a.Package.Name, name) {
			continue
		}
		if slices.Contains(a.Versions, version) {
			return true
		}
		for _, rg := range a.Ranges {
			if (rg.Type == "ECOSYSTEM" || rg.Type == "SEMVER") && rangeAffects(ecosystem, rg.Events, version) {
				return true
			}
		}
	}
	return false
}

func rangeAffects(ecosystem string, events []map[string]string, version string) bool {
	if _, ok := pkgver.CompareEcosystem(ecosystem, version, version); !ok || version == "" {
		return false
	}
	cmp := func(a, b string) int {
		c, _ := pkgver.CompareEcosystem(ecosystem, a, b)
		return c
	}
	type event struct{ kind, v string }
	var evs []event
	for _, e := range events {
		for _, kind := range []string{"introduced", "fixed", "last_affected"} {
			if v := e[kind]; v != "" {
				evs = append(evs, event{kind, v})
			}
		}
	}
	sort.SliceStable(evs, func(i, j int) bool {
		if evs[i].v == "0" || evs[j].v == "0" {
			return evs[i].v == "0" && evs[j].v != "0"
		}
		return cmp(evs[i].v, evs[j].v) < 0
	})
	affected := false
	for _, e := range evs {
		switch e.kind {
		case "introduced":
			if e.v == "0" || cmp(version, e.v) >= 0 {
				affected = true
			}
		case "fixed":
			if cmp(version, e.v) >= 0 {
				affected = false
			}
		case "last_affected":
			if cmp(version, e.v) > 0 {
				affected = false
			}
		}
	}
	return affected
}

// ImportOffline imports new or changed OSV archives from <OfflineDir>/osv
// (removed ones are dropped) and the KEV and EPSS files. When the
// vulnerability data changed, cached package queries are cleared and every
// host is scanned again. It reports whether the OSV data changed.
func (s *Scanner) ImportOffline(ctx context.Context) (bool, error) {
	dir := s.o.OfflineDir
	if dir == "" {
		return false, nil
	}
	s.importMu.Lock()
	defer s.importMu.Unlock()
	osvDir := filepath.Join(dir, "osv")
	files := map[string]fs.FileInfo{}
	_ = filepath.WalkDir(osvDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(osvDir, p)
		if d.IsDir() {
			if rel != "." && strings.Count(filepath.ToSlash(rel), "/") >= 1 {
				return fs.SkipDir
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(p), ".zip") && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				files[filepath.ToSlash(rel)] = fi
			}
		}
		return nil
	})
	stored, err := s.o.Store.OfflineSources(ctx)
	if err != nil {
		return false, err
	}
	changed := false
	have := map[string]store.OfflineSource{}
	for _, src := range stored {
		if _, ok := files[src.Name]; !ok {
			if err := s.o.Store.ClearOfflineSource(ctx, src.Name); err != nil {
				return changed, err
			}
			changed = true
			continue
		}
		have[src.Name] = src
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var firstErr error
	for _, name := range names {
		fi := files[name]
		stamp := strconv.FormatInt(fi.Size(), 10) + ":" + strconv.FormatInt(fi.ModTime().Unix(), 10)
		if h, ok := have[name]; ok && h.Size == fi.Size() && h.ModifiedAt.Unix() == fi.ModTime().Unix() {
			continue
		}
		if s.offlineFailed[name] == stamp {
			continue // failed before and unchanged since
		}
		n, err := s.importArchive(ctx, filepath.Join(osvDir, filepath.FromSlash(name)), name, fi)
		changed = true
		if err != nil {
			if ctx.Err() != nil {
				return changed, ctx.Err()
			}
			s.offlineFailed[name] = stamp
			s.o.Logger.Warn(s.o.L.T("log.offline.import_failed"), slog.String("file", name), slog.String("error", err.Error()))
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", name, err)
			}
			continue
		}
		delete(s.offlineFailed, name)
		s.o.Logger.Info(s.o.L.T("log.offline.imported"), slog.String("file", name), slog.Int("records", n))
	}
	if changed {
		if err := s.o.Store.ClearOSVQueries(ctx); err != nil {
			return changed, err
		}
		if err := s.o.Store.MarkAllForScan(ctx); err != nil {
			return changed, err
		}
	}
	if _, err := s.offlineFile(ctx, keyOfflineKEV, filepath.Join(dir, OfflineKEVFile), s.loadKEV); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("%s: %w", OfflineKEVFile, err)
	}
	epss := filepath.Join(dir, OfflineEPSSFile)
	if _, err := os.Stat(epss); err != nil {
		epss = strings.TrimSuffix(epss, ".gz")
	}
	if _, err := s.offlineFile(ctx, keyOfflineEPSS, epss, s.loadEPSS); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("%s: %w", filepath.Base(epss), err)
	}
	if firstErr != nil {
		s.setErr(firstErr)
	}
	return changed, nil
}

// importArchive replaces one archive's records.
func (s *Scanner) importArchive(ctx context.Context, path, name string, fi fs.FileInfo) (int, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return 0, err
	}
	defer zr.Close()
	if err := s.o.Store.ClearOfflineSource(ctx, name); err != nil {
		return 0, err
	}
	var batch []store.OfflineRecord
	n := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := s.o.Store.AddOfflineRecords(ctx, name, batch)
		batch = batch[:0]
		return err
	}
	for _, f := range zr.File {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		if !strings.EqualFold(filepath.Ext(f.Name), ".json") || f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return n, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, 64<<20))
		rc.Close()
		if err != nil {
			return n, err
		}
		rec, err := parseOfflineRecord(data)
		if err != nil || rec.ID == "" {
			continue
		}
		compact, err := compactJSON(rec)
		if err != nil {
			continue
		}
		r := store.OfflineRecord{ID: rec.ID, Modified: rec.Modified, Data: compact}
		for _, a := range rec.Affected {
			r.Packages = append(r.Packages, [2]string{a.Package.Ecosystem, indexName(a.Package.Ecosystem, a.Package.Name)})
		}
		batch = append(batch, r)
		n++
		if len(batch) >= offlineBatch {
			if err := flush(); err != nil {
				return n, err
			}
		}
	}
	if err := flush(); err != nil {
		return n, err
	}
	return n, s.o.Store.SaveOfflineSource(ctx, store.OfflineSource{Name: name, Size: fi.Size(), ModifiedAt: fi.ModTime(), Records: n})
}

// offlineFile loads a KEV or EPSS file when it is new or changed.
func (s *Scanner) offlineFile(ctx context.Context, key, path string, load func(context.Context, io.Reader) error) (bool, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return false, nil
	}
	stamp := strconv.FormatInt(fi.Size(), 10) + ":" + strconv.FormatInt(fi.ModTime().Unix(), 10)
	raw, err := s.o.Store.Settings(ctx)
	if err != nil {
		return false, err
	}
	if raw[key] == stamp {
		return false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	// A file that does not load is not tried again until it changes.
	lerr := load(ctx, f)
	if err := s.o.Store.SaveSettings(ctx, map[string]string{key: stamp}); err != nil {
		return false, err
	}
	return lerr == nil, lerr
}
