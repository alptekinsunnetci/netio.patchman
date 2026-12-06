package web

import (
	"errors"
	"mime"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"netio.patchman/internal/agentsign"
	"netio.patchman/internal/auth"
	"netio.patchman/internal/i18n"
	"netio.patchman/internal/notify"
	"netio.patchman/internal/protocol"
	"netio.patchman/internal/schedule"
	"netio.patchman/internal/settings"
	"netio.patchman/internal/store"
	"netio.patchman/internal/summary"
	"netio.patchman/internal/timeutil"
	"netio.patchman/internal/vuln"
)

func parseEmail(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil {
		return "", err
	}
	return a.Address, nil
}

// ---------- agents & enrollment tokens ----------

type newToken struct {
	Name    string
	Token   string
	Command installPicker
}

// installTarget is one distribution family in the install command picker.
// The defaults follow a stock installation: Ubuntu and Fedora create a sudo
// user and lock root, while RHEL-family, Debian (with a root password), SUSE
// and Alpine are usually administered as root and may not have sudo at all.
// Minimal Debian and Alpine ship wget but not curl.
type installTarget struct {
	ID       string // i18n key suffix: agents.install.os.<ID>
	Wget     bool
	Sudo     bool // default privilege mode
	Windows  bool // PowerShell command; no sudo choice
	AsRoot   string
	WithSudo string
}

// Command is the command for the target's default privilege mode.
func (t installTarget) Command() string {
	if t.Sudo {
		return t.WithSudo
	}
	return t.AsRoot
}

// installPicker is the data for the "installcmd" template: one command per
// distribution and privilege mode. Without JS the first target is shown.
type installPicker struct {
	ID      string // element id prefix
	Targets []installTarget
}

// Default is the command shown before a distribution is picked.
func (p installPicker) Default() string { return p.Targets[0].Command() }

var installTargets = []installTarget{
	{ID: "ubuntu", Sudo: true},
	{ID: "debian", Wget: true},
	{ID: "rhel"},
	{ID: "fedora", Sudo: true},
	{ID: "suse"},
	{ID: "alpine", Wget: true},
	{ID: "windows", Windows: true},
}

// windowsInstallCommand runs install-agent.ps1 from the server in an
// elevated PowerShell. The script is fetched and run in memory, so the
// execution policy needs no change on the machine.
func windowsInstallCommand(base, token, locale string) string {
	// PowerShell single-quoted strings escape ' as ''.
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	args := " -ServerUrl " + q(base) + " -Token " + q(token)
	if locale != "" && locale != i18n.DefaultLocale {
		args += " -Locale " + locale
	}
	// TLS 1.2 for Windows Server 2016; the script is saved with a UTF-8 BOM
	// (Turkish output from a local file), which a script block must not start with.
	return `powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; ` +
		`& ([scriptblock]::Create((irm ` + q(base+"/downloads/install-agent.ps1") + `).TrimStart([char]65279)))` + args + `"`
}

// installCommands builds the install command; a non-default locale makes the
// agent write its log and job messages in that language.
func installCommands(base, token, locale string, wget bool) (asRoot, withSudo string) {
	fetch := "curl -fsSL " + base + "/downloads/install-agent.sh"
	if wget {
		fetch = "wget -qO- " + base + "/downloads/install-agent.sh"
	}
	args := " -s -- --server-url " + base + " --token " + token
	if locale != "" && locale != i18n.DefaultLocale {
		args += " --locale " + locale
	}
	return fetch + " | sh" + args, fetch + " | sudo sh" + args
}

func (s *Server) installCommand(id, token string) installPicker {
	base := s.baseURL()
	p := installPicker{ID: id}
	for _, t := range installTargets {
		t.AsRoot, t.WithSudo = installCommands(base, token, s.l.Locale(), t.Wget)
		if t.Windows {
			t.AsRoot = windowsInstallCommand(base, token, s.l.Locale())
			t.WithSudo = t.AsRoot
		}
		p.Targets = append(p.Targets, t)
	}
	return p
}

func (s *Server) agents(w http.ResponseWriter, r *http.Request) {
	s.renderAgents(w, r, nil, http.StatusOK)
}

func (s *Server) renderAgents(w http.ResponseWriter, r *http.Request, nt *newToken, status int) {
	ctx := r.Context()
	tokens, err := s.st.ListEnrollmentTokens(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	pg := pageNumber(r)
	hosts, total, err := s.st.ListHosts(ctx, store.HostFilter{OfflineAfter: s.offlineAfter(), Status: r.URL.Query().Get("status")}, store.Page{Number: pg, Size: pageSize})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	versions, _ := s.st.AgentVersions(ctx)
	cfg, _ := settings.Load(ctx, s.st)
	signing, err := s.signingState(ctx, cfg)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	outdated := 0
	for _, v := range versions {
		if v[0] != s.o.Release.Version {
			n, _ := strconv.Atoi(v[1])
			outdated += n
		}
	}
	var archs []string
	for _, p := range protocol.AgentPlatforms {
		if _, ok := s.o.Release.For(p[0], p[1]); ok {
			archs = append(archs, p[0]+"/"+p[1])
		}
	}
	d := s.page(r, s.l.T("nav.agents"), "agents")
	d.Data = map[string]any{
		"Tokens": tokens, "NewToken": nt, "Hosts": hosts, "Pager": newPager(r, pg, total), "Versions": versions,
		"Release": s.o.Release, "ReleaseArchs": strings.Join(archs, ", "), "AutoUpdate": cfg.AgentAutoUpdate, "Outdated": outdated,
		"Signing": signing, "Signers": strings.Join(s.o.Release.Signers(), ", "), "TrustedKeys": strings.Join(agentsign.KeyIDs(cfg.AgentUpdateKeys), ", "),
		"BaseURL": s.baseURL(), "ExampleCommand": s.installCommand("example-command", s.l.T("agents.install.token_placeholder")),
		"Status": r.URL.Query().Get("status"),
	}
	s.render(w, r, status, "agents", d)
}

func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		s.redirect(w, r, "/agents", "error", s.l.T("validation.required", "field", s.l.T("agents.token.name")))
		return
	}
	days, _ := strconv.Atoi(r.PostFormValue("valid_days"))
	maxUses, _ := strconv.Atoi(r.PostFormValue("max_uses"))
	if days < 0 || days > 3650 || maxUses < 0 || maxUses > 100000 {
		s.redirect(w, r, "/agents", "error", s.l.T("agents.token.invalid_limits"))
		return
	}
	var expires time.Time
	if days > 0 {
		expires = timeutil.Now().Add(time.Duration(days) * 24 * time.Hour)
	}
	token := "npe_" + auth.RandomToken(24)
	prefix := token[:10]
	id, err := s.st.CreateEnrollmentToken(r.Context(), name, auth.HashToken(token), prefix, sessionFrom(r).user.ID, expires, maxUses)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "token.create", name, "token_id="+strconv.FormatInt(id, 10))
	// The token is shown exactly once; only its hash is stored.
	s.renderAgents(w, r, &newToken{Name: name, Token: token, Command: s.installCommand("new-command", token)}, http.StatusOK)
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if err := s.st.RevokeEnrollmentToken(r.Context(), id); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "token.revoke", strconv.FormatInt(id, 10), "")
	s.redirect(w, r, "/agents", "success", s.l.T("agents.token.revoked"))
}

// ---------- notifications ----------

func (s *Server) notifications(w http.ResponseWriter, r *http.Request) {
	unread := r.URL.Query().Get("filter") == "unread"
	pg := pageNumber(r)
	rows, total, err := s.st.ListNotifications(r.Context(), unread, store.Page{Number: pg, Size: pageSize})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := s.page(r, s.l.T("nav.notifications"), "notifications")
	d.Data = map[string]any{"Rows": rows, "UnreadOnly": unread, "Pager": newPager(r, pg, total)}
	s.render(w, r, http.StatusOK, "notifications", d)
}

func (s *Server) notificationsRead(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err := s.st.MarkNotificationsRead(r.Context(), id); err != nil {
		s.serverError(w, r, err)
		return
	}
	if link := r.PostFormValue("link"); id > 0 && strings.HasPrefix(link, "/") && !strings.HasPrefix(link, "//") {
		http.Redirect(w, r, link, http.StatusSeeOther)
		return
	}
	s.redirect(w, r, "/notifications", "success", s.l.T("notifications.marked_read"))
}

// ---------- users ----------

func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	s.renderUsers(w, r, http.StatusOK, "", map[string]string{})
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, status int, errMsg string, form map[string]string) {
	list, err := s.st.ListUsers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := s.page(r, s.l.T("nav.users"), "users")
	d.Error = errMsg
	d.Data = map[string]any{"Users": list, "Form": form, "Roles": []string{store.RoleAdmin, store.RoleOperator, store.RoleViewer}, "Sources": userSources}
	s.render(w, r, status, "users", d)
}

func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	email := strings.TrimSpace(r.PostFormValue("email"))
	role := r.PostFormValue("role")
	source := r.PostFormValue("auth_source")
	if source == "" {
		source = store.AuthLocal
	}
	pw, pw2 := r.PostFormValue("password"), r.PostFormValue("password_confirm")
	form := map[string]string{"name": name, "email": email, "role": role, "auth_source": source}
	if !store.ValidAuthSource(source) {
		s.renderUsers(w, r, http.StatusBadRequest, s.l.T("validation.invalid_choice"), form)
		return
	}
	// Accounts that sign in through the provider or directory have no
	// password here; they are linked by email at their first sign-in.
	if msg := s.validateUserInput(name, email, pw, pw2, source == store.AuthLocal); msg != "" {
		s.renderUsers(w, r, http.StatusBadRequest, msg, form)
		return
	}
	if !store.ValidRole(role) {
		s.renderUsers(w, r, http.StatusBadRequest, s.l.T("user.error.invalid_role"), form)
		return
	}
	hash := ""
	if source == store.AuthLocal {
		var err error
		if hash, err = auth.HashPassword(pw); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	_, err := s.st.CreateUser(r.Context(), store.User{Email: email, Name: name, PasswordHash: hash, Role: role, AuthSource: source})
	if errors.Is(err, store.ErrDuplicate) {
		s.renderUsers(w, r, http.StatusConflict, s.l.T("user.error.duplicate_email"), form)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "user.create", email, "role="+role+" source="+source)
	s.redirect(w, r, "/users", "success", s.l.T("user.created", "email", email))
}

func (s *Server) userOr404(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	id, ok := pathID(r)
	if !ok {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return store.User{}, false
	}
	u, err := s.st.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.errorPage(w, r, http.StatusNotFound, "error.not_found")
		return u, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return u, false
	}
	return u, true
}

func (s *Server) user(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userOr404(w, r)
	if !ok {
		return
	}
	groups, err := s.st.ListGroups(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	member := map[int64]bool{}
	for _, id := range u.GroupIDs {
		member[id] = true
	}
	d := s.page(r, u.Name, "users")
	d.Data = map[string]any{"U": u, "Roles": []string{store.RoleAdmin, store.RoleOperator, store.RoleViewer}, "Groups": groups, "Member": member,
		"Sources": userSources}
	s.render(w, r, http.StatusOK, "user", d)
}

// userSources are the sign-in sources in form order.
var userSources = []string{store.AuthLocal, store.AuthOIDC, store.AuthLDAP}

// userSource changes where a user signs in. Switching to a local account
// creates a random password (shown once, like a reset); switching to the
// provider or directory removes the password and links the account again at
// the next sign-in. The user's sessions end.
func (s *Server) userSource(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userOr404(w, r)
	if !ok {
		return
	}
	back := "/users/" + strconv.FormatInt(u.ID, 10)
	source := r.PostFormValue("auth_source")
	if !store.ValidAuthSource(source) {
		s.redirect(w, r, back, "error", s.l.T("validation.invalid_choice"))
		return
	}
	if source == u.AuthSource {
		s.redirect(w, r, back, "info", s.l.T("user.source_unchanged"))
		return
	}
	if u.ID == sessionFrom(r).user.ID {
		s.redirect(w, r, back, "error", s.l.T("user.error.source_self"))
		return
	}
	if err := s.st.SetAuthSource(r.Context(), u.ID, source, ""); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "user.source_changed", u.Email, "from="+u.AuthSource+" to="+source)
	if source != store.AuthLocal {
		s.redirect(w, r, back, "success", s.l.T("user.source_changed", "source", s.l.T("user.source."+source)))
		return
	}
	s.userResetPassword(w, r)
}

// wouldRemoveLastAdmin reports whether changing u leaves no active admin.
func (s *Server) wouldRemoveLastAdmin(r *http.Request, u store.User, newRole string, disabled bool) bool {
	if !u.IsAdmin() || u.Disabled || (newRole == store.RoleAdmin && !disabled) {
		return false
	}
	n, err := s.st.CountActiveAdmins(r.Context())
	return err != nil || n <= 1
}

func (s *Server) userUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userOr404(w, r)
	if !ok {
		return
	}
	back := "/users/" + strconv.FormatInt(u.ID, 10)
	name := strings.TrimSpace(r.PostFormValue("name"))
	role := r.PostFormValue("role")
	disabled := r.PostFormValue("disabled") == "1"
	if name == "" {
		s.redirect(w, r, back, "error", s.l.T("validation.required", "field", s.l.T("user.field.name")))
		return
	}
	if !store.ValidRole(role) {
		s.redirect(w, r, back, "error", s.l.T("user.error.invalid_role"))
		return
	}
	if s.wouldRemoveLastAdmin(r, u, role, disabled) {
		s.redirect(w, r, back, "error", s.l.T("user.error.last_admin"))
		return
	}
	if err := s.st.UpdateUser(r.Context(), u.ID, name, role, disabled); err != nil {
		s.serverError(w, r, err)
		return
	}
	// Administrators always see every host.
	scoped := r.PostFormValue("scope") == "groups" && role != store.RoleAdmin
	groups := formIDs(r, "group_ids")
	if _, ok := r.PostForm["scope"]; ok {
		if err := s.st.SetUserGroups(r.Context(), u.ID, scoped, groups); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	details := "role=" + role + " disabled=" + strconv.FormatBool(disabled)
	if scoped {
		details += " groups=" + strconv.Itoa(len(groups))
	}
	s.audit(r, "user.update", u.Email, details)
	s.redirect(w, r, back, "success", s.l.T("common.saved"))
}

func (s *Server) userResetPassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userOr404(w, r)
	if !ok {
		return
	}
	if u.External() {
		s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "error", s.l.T("user.error.external_password"))
		return
	}
	pw := auth.RandomPassword()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.st.SetPassword(r.Context(), u.ID, hash, ""); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "user.password_reset", u.Email, "")
	d := s.page(r, u.Name, "users")
	d.Data = map[string]any{"U": u, "Roles": []string{store.RoleAdmin, store.RoleOperator, store.RoleViewer}, "NewPassword": pw, "Sources": userSources}
	s.render(w, r, http.StatusOK, "user", d)
}

func (s *Server) userDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userOr404(w, r)
	if !ok {
		return
	}
	back := "/users/" + strconv.FormatInt(u.ID, 10)
	if u.ID == sessionFrom(r).user.ID {
		s.redirect(w, r, back, "error", s.l.T("user.error.delete_self"))
		return
	}
	if s.wouldRemoveLastAdmin(r, u, "", true) {
		s.redirect(w, r, back, "error", s.l.T("user.error.last_admin"))
		return
	}
	if err := s.st.DeleteUser(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "user.delete", u.Email, "")
	s.redirect(w, r, "/users", "success", s.l.T("user.deleted", "email", u.Email))
}

// ---------- settings ----------

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	cfg, err := settings.Load(r.Context(), s.st)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	kevCount, _ := s.st.KEVCount(r.Context())
	d := s.page(r, s.l.T("nav.settings"), "settings")
	d.Data = map[string]any{
		"Cfg": cfg, "Recipients": strings.Join(cfg.EmailRecipients, "\n"), "EmailConfigured": s.o.Notifier.EmailConfigured(),
		"Scan": s.o.Scanner.Status(), "KEVCount": kevCount, "Backup": s.backupData(cfg),
		"Severities":   []vuln.Severity{vuln.SeverityCritical, vuln.SeverityHigh, vuln.SeverityMedium, vuln.SeverityLow},
		"SummaryKinds": summary.Kinds,
	}
	s.render(w, r, http.StatusOK, "settings", d)
}

func (s *Server) settingsSave(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	b := func(k string) string { return strconv.FormatBool(r.PostFormValue(k) == "1") }
	intIn := func(k string, lo, hi int) (string, bool) {
		v, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(k)))
		return strconv.Itoa(v), err == nil && v >= lo && v <= hi
	}
	kv := map[string]string{
		settings.KeyEmailEnabled:      b("email_enabled"),
		settings.KeyEmailKEVAlways:    b("email_kev_always"),
		settings.KeyEmailAgentOffline: b("email_agent_offline"),
		settings.KeyEmailJobFailed:    b("email_job_failed"),
		settings.KeyEmailServerUpdate: b("email_server_update"),
		settings.KeyScanEnabled:       b("scan_enabled"),
		settings.KeyAgentAutoUpdate:   b("agent_auto_update"),
		settings.KeyAuthRequireMFA:    b("auth_require_mfa"),
	}
	if v, ok := r.PostForm["email_summary"]; ok {
		if len(v) == 1 && summary.Valid(v[0]) {
			kv[settings.KeyEmailSummary] = v[0]
		}
	}
	// Forms without the backup section (older pages, tests) keep the stored values.
	if _, ok := r.PostForm["backup_time"]; ok {
		kv[settings.KeyBackupEnabled] = b("backup_enabled")
	}
	var bad []string
	for _, f := range []struct {
		form, key, label string
		lo, hi           int
	}{
		{"email_digest_threshold", settings.KeyEmailDigestThreshold, "settings.email.digest_threshold", 1, 1000},
		{"agent_offline_minutes", settings.KeyAgentOfflineMinutes, "settings.agent.offline_minutes", 2, 10080},
		{"agent_checkin_seconds", settings.KeyAgentCheckinSeconds, "settings.agent.checkin_seconds", 15, 3600},
		{"agent_report_minutes", settings.KeyAgentReportMinutes, "settings.agent.report_minutes", 5, 1440},
		{"retention_days", settings.KeyRetentionDays, "settings.retention.days", 7, 3650},
		{"risk_max_days", settings.KeyRiskMaxDays, "settings.risk.max_days", 0, 3650},
		{"backup_keep", settings.KeyBackupKeep, "settings.backup.keep", 1, 365},
	} {
		if (f.form == "risk_max_days" || f.form == "backup_keep") && strings.TrimSpace(r.PostFormValue(f.form)) == "" {
			continue // not on the form (older page): keep the stored value
		}
		v, ok := intIn(f.form, f.lo, f.hi)
		if !ok {
			bad = append(bad, s.l.T("validation.range", "field", s.l.T(f.label), "min", f.lo, "max", f.hi))
			continue
		}
		kv[f.key] = v
	}
	sev := r.PostFormValue("email_min_severity")
	switch vuln.Severity(sev) {
	case vuln.SeverityCritical, vuln.SeverityHigh, vuln.SeverityMedium, vuln.SeverityLow:
		kv[settings.KeyEmailMinSeverity] = sev
	default:
		bad = append(bad, s.l.T("validation.required", "field", s.l.T("settings.email.min_severity")))
	}
	rawRecipients := r.PostFormValue("email_recipients")
	recipients := settings.ParseRecipients(rawRecipients)
	if strings.TrimSpace(rawRecipients) != "" && len(recipients) == 0 {
		bad = append(bad, s.l.T("validation.invalid_email"))
	}
	kv[settings.KeyEmailRecipients] = strings.Join(recipients, ",")
	// Sections missing from the form (older pages, tests) keep the stored values.
	if _, ok := r.PostForm["sla_critical_days"]; ok {
		for _, f := range []struct{ form, key, label string }{
			{"sla_critical_days", settings.KeySLACriticalDays, "settings.sla.critical"},
			{"sla_high_days", settings.KeySLAHighDays, "settings.sla.high"},
			{"sla_medium_days", settings.KeySLAMediumDays, "settings.sla.medium"},
			{"sla_low_days", settings.KeySLALowDays, "settings.sla.low"},
		} {
			v, ok := intIn(f.form, 0, 3650)
			if !ok {
				bad = append(bad, s.l.T("validation.range", "field", s.l.T(f.label), "min", 0, "max", 3650))
				continue
			}
			kv[f.key] = v
		}
		kv[settings.KeyEmailSLAOverdue] = b("email_sla_overdue")
	}
	if _, ok := r.PostForm["inventory_section"]; ok {
		kv[settings.KeySoftwareNotify] = b("software_notify")
		kv[settings.KeyEOLNotify] = b("eol_notify")
		if v, ok := intIn("eol_warn_days", 0, 730); ok {
			kv[settings.KeyEOLWarnDays] = v
		} else {
			bad = append(bad, s.l.T("validation.range", "field", s.l.T("settings.eol.warn_days"), "min", 0, "max", 730))
		}
	}
	if _, ok := r.PostForm["health_delay"]; ok {
		kv[settings.KeyRequirePreview] = b("require_preview")
		kv[settings.KeyHealthPolicy] = "abort"
		if r.PostFormValue("health_policy") == "continue" {
			kv[settings.KeyHealthPolicy] = "continue"
		}
		if v, ok := intIn("health_delay", 0, 600); ok {
			kv[settings.KeyHealthDelay] = v
		} else {
			bad = append(bad, s.l.T("validation.range", "field", s.l.T("settings.health.delay"), "min", 0, "max", 600))
		}
	}
	if _, ok := r.PostForm["monitor_section"]; ok {
		for _, f := range []struct {
			field, key, label string
			max               int
		}{
			{"health_monitor", settings.KeyHealthMonitor, "settings.monitor.interval", 1440},
			{"health_disk_warn", settings.KeyHealthDiskWarn, "settings.monitor.disk", 100},
			{"health_memory_warn", settings.KeyHealthMemoryWarn, "settings.monitor.memory", 100},
			{"health_cpu_warn", settings.KeyHealthCPUWarn, "settings.monitor.cpu", 1000},
		} {
			if v, ok := intIn(f.field, 0, f.max); ok {
				kv[f.key] = v
			} else {
				bad = append(bad, s.l.T("validation.range", "field", s.l.T(f.label), "min", 0, "max", f.max))
			}
		}
	}
	if raw, ok := r.PostForm["update_exclude"]; ok {
		patterns, invalid := protocol.ParseExcludePatterns(raw[0])
		if len(invalid) > 0 {
			bad = append(bad, s.l.T("exclude.error.invalid", "patterns", strings.Join(invalid, ", ")))
		}
		kv[settings.KeyUpdateExclude] = strings.Join(patterns, ", ")
	}
	if raw, ok := r.PostForm["agent_update_keys"]; ok {
		if keys, err := agentsign.ParsePublicKeys(raw[0]); err != nil {
			bad = append(bad, s.l.T("settings.agent.update_keys_invalid", "max", agentsign.MaxKeys))
		} else {
			kv[settings.KeyAgentUpdateKeys] = strings.Join(keys, "\n")
		}
	}
	if raw, ok := r.PostForm["backup_time"]; ok {
		if m, ok := schedule.ParseClock(strings.TrimSpace(raw[0])); ok {
			kv[settings.KeyBackupMinute] = strconv.Itoa(m)
		} else {
			bad = append(bad, s.l.T("schedule.error.time"))
		}
	}
	if len(bad) > 0 {
		s.redirect(w, r, "/settings", "error", strings.Join(bad, " "))
		return
	}
	if err := s.st.SaveSettings(r.Context(), kv); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.reloadSettingsCache(r.Context())
	s.audit(r, "settings.update", "", "")
	s.redirect(w, r, "/settings", "success", s.l.T("common.saved"))
}

func (s *Server) settingsTestEmail(w http.ResponseWriter, r *http.Request) {
	back := "/settings"
	if r.PostFormValue("back") == "/settings/system" {
		back = "/settings/system"
	}
	to, err := parseEmail(strings.TrimSpace(r.PostFormValue("to")))
	if err != nil {
		s.redirect(w, r, back, "error", s.l.T("validation.invalid_email"))
		return
	}
	if err := s.o.Notifier.SendTest(r.Context(), to); err != nil {
		msg := err.Error()
		if errors.Is(err, notify.ErrEmailDisabled) {
			msg = s.l.T("settings.email.not_configured")
		}
		s.redirect(w, r, back, "error", s.l.T("settings.email.test_failed", "error", msg))
		return
	}
	s.audit(r, "settings.test_email", to, "")
	s.redirect(w, r, back, "success", s.l.T("settings.email.test_sent", "to", to))
}

// summaryKind reads the weekly/monthly choice of the summary forms.
func summaryKind(r *http.Request) string {
	if r.FormValue("kind") == summary.Monthly {
		return summary.Monthly
	}
	return summary.Weekly
}

// settingsSummarySend mails the summary of the latest period now.
func (s *Server) settingsSummarySend(w http.ResponseWriter, r *http.Request) {
	kind := summaryKind(r)
	if err := s.o.Notifier.SendSummary(r.Context(), kind); err != nil {
		msg := err.Error()
		switch {
		case errors.Is(err, notify.ErrEmailDisabled):
			msg = s.l.T("settings.email.not_configured")
		case errors.Is(err, notify.ErrNoRecipients):
			msg = s.l.T("settings.summary.no_recipients")
		}
		s.redirect(w, r, "/settings#summary", "error", s.l.T("settings.summary.failed", "error", msg))
		return
	}
	s.audit(r, "summary.send", kind, "")
	s.redirect(w, r, "/settings#summary", "success", s.l.T("settings.summary.sent"))
}

// settingsSummaryPDF downloads the summary of the latest period as PDF.
func (s *Server) settingsSummaryPDF(w http.ResponseWriter, r *http.Request) {
	cfg, err := settings.Load(r.Context(), s.st)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	kind := summaryKind(r)
	from, to := summary.Period(kind, timeutil.Now(), s.f.Location())
	rep, err := summary.Build(r.Context(), s.st, kind, from, to, cfg.SLA(), cfg.OfflineAfter())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	t := summary.Text{L: s.l, F: s.f}
	pdf, err := t.PDF(rep)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "summary.download", kind, "")
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": t.FileName(rep)}))
	_, _ = w.Write(pdf)
}

func (s *Server) settingsScanNow(w http.ResponseWriter, r *http.Request) {
	if err := s.st.MarkAllForScan(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.o.Scanner.Trigger()
	s.audit(r, "scan.trigger", "", "")
	s.redirect(w, r, "/settings", "success", s.l.T("settings.scan.triggered"))
}
