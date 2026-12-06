package web

import (
	"net/http"
	"time"
)

// apiHostApps lists a host's application dependency files with the
// vulnerabilities found in their packages (GET /api/v1/hosts/{id}/applications).
func (s *Server) apiHostApps(w http.ResponseWriter, r *http.Request) {
	h, ok := s.apiHostOr404(w, r)
	if !ok {
		return
	}
	files, err := s.st.HostApps(r.Context(), h.ID)
	if err != nil {
		s.apiError(w, http.StatusInternalServerError, "internal")
		return
	}
	findings, err := s.st.AppFindings(r.Context(), h.ID, "")
	if err != nil {
		s.apiError(w, http.StatusInternalServerError, "internal")
		return
	}
	at, err := s.st.AppsScannedAt(r.Context(), h.ID)
	if err != nil {
		s.apiError(w, http.StatusInternalServerError, "internal")
		return
	}
	type finding struct {
		CVEID            string    `json:"cve_id"`
		Title            string    `json:"title"`
		Severity         string    `json:"severity"`
		CVSSScore        *float64  `json:"cvss_score"`
		KnownExploited   bool      `json:"known_exploited"`
		Package          string    `json:"package"`
		InstalledVersion string    `json:"installed_version"`
		FixedVersion     string    `json:"fixed_version"`
		FirstDetectedAt  time.Time `json:"first_detected_at"`
	}
	type file struct {
		Path         string         `json:"path"`
		Ecosystem    string         `json:"ecosystem"`
		Kind         string         `json:"kind"`
		PackageCount int            `json:"package_count"`
		FirstSeenAt  time.Time      `json:"first_seen_at"`
		UpdatedAt    time.Time      `json:"updated_at"`
		ScannedAt    *time.Time     `json:"scanned_at"`
		Counts       map[string]int `json:"vulnerabilities"`
		Findings     []finding      `json:"findings"`
	}
	byPath := map[string][]finding{}
	for _, f := range findings {
		byPath[f.Path] = append(byPath[f.Path], finding{CVEID: f.CVEID, Title: f.Title, Severity: string(f.Severity), CVSSScore: f.CVSSScore,
			KnownExploited: f.KnownExploited, Package: f.PackageName, InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion,
			FirstDetectedAt: f.FirstDetectedAt.UTC()})
	}
	out := make([]file, 0, len(files))
	for _, m := range files {
		v := file{Path: m.Path, Ecosystem: m.Ecosystem, Kind: m.Kind, PackageCount: m.PackageCount, FirstSeenAt: m.FirstSeenAt.UTC(),
			UpdatedAt: m.UpdatedAt.UTC(), ScannedAt: tsPtr(m.ScannedAt),
			Counts: map[string]int{"critical": m.Vulns.Critical, "high": m.Vulns.High, "medium": m.Vulns.Medium, "low": m.Vulns.Low,
				"unknown": m.Vulns.Other, "known_exploited": m.KEV},
			Findings: byPath[m.Path]}
		if v.Findings == nil {
			v.Findings = []finding{}
		}
		out = append(out, v)
	}
	s.apiJSON(w, http.StatusOK, map[string]any{"host_id": h.ID, "searched_at": tsPtr(at), "files": out})
}
