package web

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"netio.patchman/internal/brand"
	"netio.patchman/internal/store"
)

// offlineView is the offline vulnerability data panel of the system page.
type offlineView struct {
	On         bool
	Dir        string
	Sources    []store.OfflineSource
	Records    int
	Packages   int
	Ecosystems []string // OSV ecosystem base names in use
	Command    string   // download command for a machine with internet access
}

func (s *Server) offlineView(ctx context.Context, dir string, on bool) (offlineView, error) {
	v := offlineView{On: on, Dir: dir}
	var err error
	if v.Sources, err = s.st.OfflineSources(ctx); err != nil {
		return v, err
	}
	if v.Records, v.Packages, err = s.st.OfflineCounts(ctx); err != nil {
		return v, err
	}
	ecos, err := s.st.EcosystemsInUse(ctx)
	if err != nil {
		return v, err
	}
	for _, e := range ecos {
		base, _, _ := strings.Cut(e, ":")
		if base != "" && !slices.Contains(v.Ecosystems, base) {
			v.Ecosystems = append(v.Ecosystems, base)
		}
	}
	slices.Sort(v.Ecosystems)
	v.Command = brand.ServerBinary + " offline-download -out ./offline"
	if len(v.Ecosystems) > 0 {
		v.Command += ` -ecosystems "` + strings.Join(v.Ecosystems, ",") + `"`
	}
	return v, nil
}

// offlineImport asks the scanner to import the offline data now (it also
// checks the directory on every cycle).
func (s *Server) offlineImport(w http.ResponseWriter, r *http.Request) {
	s.o.Scanner.Trigger()
	s.audit(r, "offline.import", "", "")
	s.redirect(w, r, "/settings/system#offline", "success", s.l.T("system.offline.import_started"))
}
