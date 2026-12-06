package web

import (
	"archive/zip"
	"context"
	"net/http"
	"strconv"
	"time"

	"netio.patchman/internal/brand"
	"netio.patchman/internal/sbom"
	"netio.patchman/internal/store"
	"netio.patchman/internal/timeutil"
	"netio.patchman/internal/version"
)

// SBOM export: a host's package inventory as CycloneDX 1.6 (with its
// vulnerabilities and their triage state) or SPDX 2.3 JSON. One host as a
// file (/servers/{id}/sbom, API /api/v1/hosts/{id}/sbom), the server list's
// current filter as a zip (/servers/sbom.zip). Group scopes apply through the
// store queries.

func sbomFormat(r *http.Request) string {
	if f := r.URL.Query().Get("format"); f != "" {
		return f
	}
	return sbom.CycloneDX
}

// sbomDocument builds one host's document.
func (s *Server) sbomDocument(ctx context.Context, h store.Host, format string, at time.Time) ([]byte, error) {
	pkgs, err := s.st.HostPackages(ctx, h.ID)
	if err != nil {
		return nil, err
	}
	in := sbom.Input{
		Host: sbom.Host{ID: h.ID, Hostname: h.Hostname, OSID: h.OSID, OSVersionID: h.OSVersionID, OSName: h.OSName, Kernel: h.Kernel,
			Arch: h.Arch, PackageManager: h.PackageManager},
		Packages: pkgs, Tool: brand.Name, ToolVersion: version.Version, Namespace: s.baseURL(), Created: at,
	}
	if format == sbom.CycloneDX {
		for pg := 1; ; pg++ {
			rows, _, err := s.st.ListFindings(ctx, store.FindingFilter{HostID: h.ID, Status: "all"}, store.Page{Number: pg, Size: 1000})
			if err != nil {
				return nil, err
			}
			for _, f := range rows {
				if f.Status == store.StatusResolved {
					continue
				}
				in.Findings = append(in.Findings, sbom.Finding{CVEID: f.CVEID, Title: f.Title, Severity: string(f.Severity), Score: f.CVSSScore,
					Package: f.PackageName, Installed: f.InstalledVersion, Fixed: f.FixedVersion, Status: f.Status, Note: f.StatusNote, KEV: f.KnownExploited})
			}
			if len(rows) < 1000 {
				break
			}
		}
	}
	return sbom.Write(format, in)
}

func (s *Server) serverSBOM(w http.ResponseWriter, r *http.Request) {
	format := sbomFormat(r)
	if !sbom.ValidFormat(format) {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	h, ok := s.hostOr404(w, r)
	if !ok {
		return
	}
	doc, err := s.sbomDocument(r.Context(), h, format, timeutil.Now())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "sbom.export", h.Hostname, "format="+format+" host_id="+strconv.FormatInt(h.ID, 10))
	w.Header().Set("Content-Type", sbom.ContentType(format))
	w.Header().Set("Content-Disposition", `attachment; filename="`+sbom.FileName(h.Hostname, format)+`"`)
	_, _ = w.Write(doc)
}

// serversSBOM streams a zip with one document per host matching the server
// list's filter.
func (s *Server) serversSBOM(w http.ResponseWriter, r *http.Request) {
	format := sbomFormat(r)
	if !sbom.ValidFormat(format) {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	ctx := r.Context()
	f := s.hostFilter(r)
	var hosts []store.Host
	for pg := 1; ; pg++ {
		list, _, err := s.st.ListHosts(ctx, f, store.Page{Number: pg, Size: 500})
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		hosts = append(hosts, list...)
		if len(list) < 500 {
			break
		}
	}
	at := timeutil.Now()
	s.audit(r, "sbom.export", "", "format="+format+" hosts="+strconv.Itoa(len(hosts)))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="sbom-`+format+`-`+at.UTC().Format("20060102-150405")+`.zip"`)
	zw := zip.NewWriter(w)
	used := map[string]int{}
	for _, h := range hosts {
		doc, err := s.sbomDocument(ctx, h, format, at)
		if err != nil {
			// Headers are sent; end the archive early and log.
			s.logger.Warn(s.l.T("log.sbom.failed"), "host", h.Hostname, "error", err.Error())
			break
		}
		name := sbom.FileName(h.Hostname, format)
		if n := used[name]; n > 0 {
			name = strconv.FormatInt(h.ID, 10) + "-" + name
		}
		used[name]++
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: at})
		if err != nil {
			break
		}
		if _, err := fw.Write(doc); err != nil {
			break
		}
	}
	_ = zw.Close()
}

func (s *Server) apiHostSBOM(w http.ResponseWriter, r *http.Request) {
	format := sbomFormat(r)
	if !sbom.ValidFormat(format) {
		s.apiError(w, http.StatusBadRequest, "bad_request")
		return
	}
	h, ok := s.apiHostOr404(w, r)
	if !ok {
		return
	}
	doc, err := s.sbomDocument(r.Context(), h, format, timeutil.Now())
	if err != nil {
		s.apiError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.audit(r, "sbom.export", h.Hostname, "format="+format+" host_id="+strconv.FormatInt(h.ID, 10))
	w.Header().Set("Content-Type", sbom.ContentType(format))
	w.Header().Set("Content-Disposition", `attachment; filename="`+sbom.FileName(h.Hostname, format)+`"`)
	_, _ = w.Write(doc)
}
