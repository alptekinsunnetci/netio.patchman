package web

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"netio.patchman/internal/store"
	"netio.patchman/internal/timeutil"
)

// Risk-acceptance rules (/risk-rules): accept or mark as false positive
// every open finding matching CVE and package patterns, by host group and
// severity. Fleet-wide (closed to group-limited users), operators and up.

var (
	cvePatternRE     = regexp.MustCompile(`^[A-Za-z0-9*?._:-]{1,100}$`)
	packagePatternRE = regexp.MustCompile(`^[A-Za-z0-9*?._:+~@/ ()-]{1,200}$`)
)

func (s *Server) riskRules(w http.ResponseWriter, r *http.Request) {
	s.renderRiskRules(w, r, http.StatusOK, "", map[string]string{"status": store.StatusAcceptedRisk, "risk_days": "90"})
}

func (s *Server) renderRiskRules(w http.ResponseWriter, r *http.Request, status int, errMsg string, form map[string]string) {
	rules, err := s.st.ListRiskRules(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	groups, err := s.st.ListGroups(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := s.page(r, s.l.T("nav.risk_rules"), "risk_rules")
	d.Error = errMsg
	d.Data = map[string]any{"Rules": rules, "Groups": groups, "Form": form, "Severities": store.RiskRuleSeverities,
		"RiskOptions": s.riskOptions(r), "Now": timeutil.Now()}
	s.render(w, r, status, "riskrules", d)
}

func (s *Server) riskRuleCreate(w http.ResponseWriter, r *http.Request) {
	in := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	form := map[string]string{"name": in("name"), "cve_pattern": in("cve_pattern"), "package_pattern": in("package_pattern"),
		"group_id": in("group_id"), "max_severity": in("max_severity"), "status": in("status"), "note": in("note"),
		"risk_days": in("risk_days"), "include_kev": in("include_kev")}
	fail := func(msg string) { s.renderRiskRules(w, r, http.StatusBadRequest, msg, form) }
	rule := store.RiskRule{Name: form["name"], CVEPattern: form["cve_pattern"], PackagePattern: form["package_pattern"],
		MaxSeverity: form["max_severity"], Status: form["status"], Note: form["note"], IncludeKEV: form["include_kev"] == "1", Enabled: true}
	switch {
	case rule.Name == "" || len([]rune(rule.Name)) > 100:
		fail(s.l.T("validation.required", "field", s.l.T("riskrule.field.name")))
		return
	case rule.CVEPattern == "" && rule.PackagePattern == "":
		fail(s.l.T("riskrule.error.pattern_required"))
		return
	case rule.CVEPattern != "" && !cvePatternRE.MatchString(rule.CVEPattern),
		rule.PackagePattern != "" && !packagePatternRE.MatchString(rule.PackagePattern):
		fail(s.l.T("riskrule.error.pattern"))
		return
	case onlyWildcards(rule.CVEPattern) && onlyWildcards(rule.PackagePattern):
		fail(s.l.T("riskrule.error.too_broad"))
		return
	case rule.Status != store.StatusAcceptedRisk && rule.Status != store.StatusFalsePositive:
		fail(s.l.T("validation.invalid_choice"))
		return
	case !store.ValidMaxSeverity(rule.MaxSeverity):
		fail(s.l.T("validation.invalid_choice"))
		return
	case rule.Note == "" || len([]rune(rule.Note)) > 1000:
		fail(s.l.T("validation.required", "field", s.l.T("riskrule.field.note")))
		return
	}
	if g := form["group_id"]; g != "" && g != "0" {
		id, err := strconv.ParseInt(g, 10, 64)
		if err != nil {
			fail(s.l.T("validation.invalid_choice"))
			return
		}
		if _, err := s.st.GroupByID(r.Context(), id); err != nil {
			fail(s.l.T("validation.invalid_choice"))
			return
		}
		rule.GroupID = id
	}
	// The rule's term is the accepted-risk term: it ends with the rule.
	if rule.Status == store.StatusAcceptedRisk {
		days, msg := s.riskDays(r)
		if msg != "" {
			fail(msg)
			return
		}
		if days > 0 {
			rule.ExpiresAt = timeutil.Now().Add(time.Duration(days) * 24 * time.Hour)
		}
	}
	sess := sessionFrom(r)
	id, err := s.st.CreateRiskRule(r.Context(), rule, sess.user.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	changed, err := s.st.ApplyRiskRules(r.Context(), 0)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "riskrule.create", rule.Name, "id="+strconv.FormatInt(id, 10)+" cve="+rule.CVEPattern+" package="+rule.PackagePattern+
		" status="+rule.Status+" findings="+strconv.FormatInt(changed, 10))
	s.redirect(w, r, "/risk-rules", "success", s.l.T("riskrule.created", "name", rule.Name, "count", changed))
}

func (s *Server) riskRuleToggle(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	rule, err := s.st.RiskRuleByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.st.SetRiskRuleEnabled(r.Context(), id, !rule.Enabled); err != nil {
		s.serverError(w, r, err)
		return
	}
	var changed int64
	if !rule.Enabled {
		if changed, err = s.st.ApplyRiskRules(r.Context(), 0); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.audit(r, "riskrule.toggle", rule.Name, "enabled="+strconv.FormatBool(!rule.Enabled))
	key := "riskrule.paused"
	if !rule.Enabled {
		key = "riskrule.resumed"
	}
	s.redirect(w, r, "/risk-rules", "success", s.l.T(key, "name", rule.Name, "count", changed))
}

func (s *Server) riskRuleDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	rule, err := s.st.RiskRuleByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	reopened, err := s.st.DeleteRiskRule(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "riskrule.delete", rule.Name, "reopened="+strconv.FormatInt(reopened, 10))
	s.redirect(w, r, "/risk-rules", "success", s.l.T("riskrule.deleted", "name", rule.Name, "count", reopened))
}

// onlyWildcards reports whether a pattern matches everything ("" too).
func onlyWildcards(p string) bool { return strings.Trim(p, "*?") == "" }
