package web

import (
	"net/http"
	"time"
)

// apiHostContainers lists a host's running containers by image, with the
// vulnerabilities found in each image (GET /api/v1/hosts/{id}/containers).
func (s *Server) apiHostContainers(w http.ResponseWriter, r *http.Request) {
	h, ok := s.apiHostOr404(w, r)
	if !ok {
		return
	}
	imgs, err := s.st.HostContainers(r.Context(), h.ID)
	if err != nil {
		s.apiError(w, http.StatusInternalServerError, "internal")
		return
	}
	findings, err := s.st.ContainerFindings(r.Context(), h.ID, "")
	if err != nil {
		s.apiError(w, http.StatusInternalServerError, "internal")
		return
	}
	type container struct {
		ID          string    `json:"id"`
		Name        string    `json:"name"`
		Image       string    `json:"image"`
		Runtime     string    `json:"runtime"`
		FirstSeenAt time.Time `json:"first_seen_at"`
		LastSeenAt  time.Time `json:"last_seen_at"`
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
	type image struct {
		ID             string         `json:"id"`
		OSID           string         `json:"os_id"`
		OSVersionID    string         `json:"os_version_id"`
		OSName         string         `json:"os_name"`
		PackageManager string         `json:"package_manager"`
		PackageCount   int            `json:"package_count"`
		Ecosystem      string         `json:"ecosystem"`
		Error          string         `json:"error"`
		ScannedAt      *time.Time     `json:"scanned_at"`
		Counts         map[string]int `json:"vulnerabilities"`
		Containers     []container    `json:"containers"`
		Findings       []finding      `json:"findings"`
	}
	byImage := map[string][]finding{}
	for _, f := range findings {
		byImage[f.ImageID] = append(byImage[f.ImageID], finding{CVEID: f.CVEID, Title: f.Title, Severity: string(f.Severity), CVSSScore: f.CVSSScore,
			KnownExploited: f.KnownExploited, Package: f.PackageName, InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion,
			FirstDetectedAt: f.FirstDetectedAt.UTC()})
	}
	out := make([]image, 0, len(imgs))
	for _, im := range imgs {
		v := image{ID: im.ID, OSID: im.OSID, OSVersionID: im.OSVersionID, OSName: im.OSName, PackageManager: im.PackageManager,
			PackageCount: im.PackageCount, Ecosystem: im.Ecosystem, Error: im.Error, ScannedAt: tsPtr(im.ScannedAt),
			Counts: map[string]int{"critical": im.Vulns.Critical, "high": im.Vulns.High, "medium": im.Vulns.Medium, "low": im.Vulns.Low,
				"unknown": im.Vulns.Other, "known_exploited": im.KEV},
			Containers: []container{}, Findings: byImage[im.ID]}
		if v.Findings == nil {
			v.Findings = []finding{}
		}
		for _, c := range im.Containers {
			v.Containers = append(v.Containers, container{ID: c.ID, Name: c.Name, Image: c.Image, Runtime: c.Runtime,
				FirstSeenAt: c.FirstSeenAt.UTC(), LastSeenAt: c.LastSeenAt.UTC()})
		}
		out = append(out, v)
	}
	s.apiJSON(w, http.StatusOK, map[string]any{"host_id": h.ID, "images": out})
}
