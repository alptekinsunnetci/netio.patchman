package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"netio.patchman/internal/selfupdate"
	"netio.patchman/internal/settings"
	"netio.patchman/internal/version"
)

// commonTimezones are offered as suggestions; any IANA zone name is accepted.
var commonTimezones = []string{
	"Europe/Istanbul", "UTC", "Europe/London", "Europe/Berlin", "Europe/Amsterdam", "Europe/Paris", "Europe/Moscow",
	"Europe/Kyiv", "Asia/Baku", "Asia/Dubai", "Asia/Tbilisi", "Asia/Almaty", "America/New_York", "America/Chicago",
	"America/Los_Angeles", "Asia/Tokyo", "Asia/Singapore", "Australia/Sydney",
}

// systemForm is the server configuration form. The SMTP password is never
// sent back to the browser.
type systemForm struct {
	BaseURL         string
	TrustProxy      bool
	Timezone        string
	LogLevel        string
	SMTPHost        string
	SMTPPort        string
	SMTPUsername    string
	SMTPFromName    string
	SMTPFromAddress string
	OSVURL          string
	KEVEnabled      bool
	KEVURL          string
	MSRCEnabled     bool
	MSRCURL         string
	EPSSEnabled     bool
	EPSSURL         string
	EOLEnabled      bool
	EOLURL          string
	UpdateEnabled   bool
	UpdateURL       string
	Offline         bool
}

func systemFormFrom(sys settings.System) systemForm {
	return systemForm{
		BaseURL: sys.BaseURLString(), TrustProxy: sys.TrustProxy, Timezone: sys.Timezone, LogLevel: sys.LogLevelName(),
		SMTPHost: sys.SMTP.Host, SMTPPort: strconv.Itoa(sys.SMTP.Port), SMTPUsername: sys.SMTP.Username,
		SMTPFromName: sys.SMTP.From.Name, SMTPFromAddress: sys.SMTP.From.Address,
		OSVURL: sys.OSVURL, KEVEnabled: sys.KEVURL != "", KEVURL: sys.KEVSourceURL,
		MSRCEnabled: sys.MSRCURL != "", MSRCURL: sys.MSRCSourceURL,
		EPSSEnabled: sys.EPSSURL != "", EPSSURL: sys.EPSSSourceURL,
		EOLEnabled: sys.EOLURL != "", EOLURL: sys.EOLSourceURL,
		UpdateEnabled: sys.UpdateURL != "", UpdateURL: sys.UpdateSourceURL,
		Offline: sys.Offline,
	}
}

func (s *Server) systemConfig(w http.ResponseWriter, r *http.Request) {
	s.renderSystem(w, r, http.StatusOK, "", systemFormFrom(s.sys()))
}

func (s *Server) renderSystem(w http.ResponseWriter, r *http.Request, status int, errMsg string, form systemForm) {
	raw, err := s.st.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	stored := map[string]bool{}
	anyStored := false
	for _, k := range settings.SystemKeys {
		_, stored[k] = raw[k]
		anyStored = anyStored || stored[k]
	}
	sys := s.sys()
	env := s.o.System.Env()
	d := s.page(r, s.l.T("system.title"), "settings")
	d.Error = errMsg
	d.Data = map[string]any{
		"Form": form, "PasswordSet": sys.SMTP.Password != "", "EmailConfigured": s.o.Notifier.EmailConfigured(),
		"Stored": stored, "AnyStored": anyStored,
		"Timezones": commonTimezones, "LogLevels": settings.LogLevels,
		"Env": map[string]any{
			"HTTPAddr": env.HTTPAddr, "Database": env.DatabaseDisplay(), "AgentDistDir": env.AgentDistDir,
			"TLS": env.TLSCertFile != "", "TLSCertFile": env.TLSCertFile, "LogFormat": env.LogFormat, "Locale": env.Locale,
		},
	}
	if s.o.Updates != nil {
		st := s.o.Updates.Status()
		d.Data.(map[string]any)["UpdateStatus"] = &st
	}
	d.Data.(map[string]any)["SelfUpdate"] = s.selfUpdateView(d)
	off, err := s.offlineView(r.Context(), env.OfflineDir(), sys.Offline)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Data.(map[string]any)["Offline"] = off
	d.SelfUpdateInline = true // the page shows the progress itself
	s.render(w, r, status, "system", d)
}

// hasControl reports whether s contains CR, LF or other control characters
// (header injection in SMTP values).
func hasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

func (s *Server) systemSave(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	in := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	f := systemForm{
		BaseURL: in("base_url"), TrustProxy: r.PostFormValue("trust_proxy") == "1", Timezone: in("timezone"), LogLevel: in("log_level"),
		SMTPHost: in("smtp_host"), SMTPPort: in("smtp_port"), SMTPUsername: in("smtp_username"),
		SMTPFromName: in("smtp_from_name"), SMTPFromAddress: in("smtp_from_address"),
		OSVURL: in("osv_url"), KEVEnabled: r.PostFormValue("kev_enabled") == "1", KEVURL: in("kev_url"),
		MSRCEnabled: r.PostFormValue("msrc_enabled") == "1", MSRCURL: in("msrc_url"),
		EPSSEnabled: r.PostFormValue("epss_enabled") == "1", EPSSURL: in("epss_url"),
		EOLEnabled: r.PostFormValue("eol_enabled") == "1", EOLURL: in("eol_url"),
		UpdateEnabled: r.PostFormValue("update_enabled") == "1", UpdateURL: in("update_url"),
		Offline: r.PostFormValue("offline") == "1",
	}
	password := r.PostFormValue("smtp_password") // not trimmed
	clearPassword := r.PostFormValue("smtp_password_clear") == "1"

	var bad []string
	field := func(key string) string { return s.l.T(key) }
	kv := map[string]string{}

	if u, err := settings.ParseBaseURL(f.BaseURL); err != nil {
		bad = append(bad, s.l.T("system.error.url", "field", field("system.base_url")))
	} else {
		kv[settings.KeyBaseURL] = u.String()
	}
	kv[settings.KeyTrustProxy] = strconv.FormatBool(f.TrustProxy)
	if _, err := settings.LoadTimezone(f.Timezone); err != nil {
		bad = append(bad, s.l.T("system.error.timezone", "value", f.Timezone))
	} else {
		kv[settings.KeyTimezone] = f.Timezone
	}
	if slices.Contains(settings.LogLevels, f.LogLevel) {
		kv[settings.KeyLogLevel] = f.LogLevel
	} else {
		bad = append(bad, s.l.T("validation.required", "field", field("system.log_level")))
	}

	if f.SMTPHost != "" && !settings.ValidSMTPHost(f.SMTPHost) {
		bad = append(bad, s.l.T("system.error.smtp_host"))
	}
	kv[settings.KeySMTPHost] = f.SMTPHost
	if p, err := strconv.Atoi(f.SMTPPort); err != nil || p < 1 || p > 65535 {
		bad = append(bad, s.l.T("validation.range", "field", field("system.smtp.port"), "min", 1, "max", 65535))
	} else {
		kv[settings.KeySMTPPort] = strconv.Itoa(p)
	}
	if hasControl(f.SMTPUsername) || hasControl(f.SMTPFromName) || hasControl(password) || len(f.SMTPFromName) > 100 {
		bad = append(bad, s.l.T("system.error.smtp_text"))
	}
	kv[settings.KeySMTPUsername] = f.SMTPUsername
	kv[settings.KeySMTPFromName] = f.SMTPFromName
	if f.SMTPFromAddress != "" {
		a, err := mail.ParseAddress(f.SMTPFromAddress)
		if err != nil {
			bad = append(bad, s.l.T("system.error.from_address"))
		} else {
			kv[settings.KeySMTPFromAddress] = a.Address
		}
	} else {
		if f.SMTPHost != "" {
			bad = append(bad, s.l.T("system.error.from_required"))
		}
		kv[settings.KeySMTPFromAddress] = ""
	}
	if clearPassword {
		kv[settings.KeySMTPPassword] = ""
	} else if password != "" {
		kv[settings.KeySMTPPassword] = password
	}

	if u, err := settings.ParseSourceURL(f.OSVURL); err != nil {
		bad = append(bad, s.l.T("system.error.url", "field", field("system.osv_url")))
	} else {
		kv[settings.KeyOSVURL] = u
	}
	kv[settings.KeyKEVEnabled] = strconv.FormatBool(f.KEVEnabled)
	if u, err := settings.ParseSourceURL(f.KEVURL); err != nil {
		if f.KEVEnabled || f.KEVURL != "" {
			bad = append(bad, s.l.T("system.error.url", "field", field("system.kev_url")))
		}
	} else {
		kv[settings.KeyKEVURL] = u
	}
	// Forms from before the MSRC fields keep the stored values.
	if _, ok := r.PostForm["msrc_url"]; ok {
		kv[settings.KeyMSRCEnabled] = strconv.FormatBool(f.MSRCEnabled)
		if u, err := settings.ParseSourceURL(f.MSRCURL); err != nil {
			if f.MSRCEnabled || f.MSRCURL != "" {
				bad = append(bad, s.l.T("system.error.url", "field", field("system.msrc_url")))
			}
		} else {
			kv[settings.KeyMSRCURL] = u
		}
	}
	if _, ok := r.PostForm["epss_url"]; ok {
		kv[settings.KeyEPSSEnabled] = strconv.FormatBool(f.EPSSEnabled)
		if u, err := settings.ParseSourceURL(f.EPSSURL); err != nil {
			if f.EPSSEnabled || f.EPSSURL != "" {
				bad = append(bad, s.l.T("system.error.url", "field", field("system.epss_url")))
			}
		} else {
			kv[settings.KeyEPSSURL] = u
		}
	}
	if _, ok := r.PostForm["eol_url"]; ok {
		kv[settings.KeyEOLEnabled] = strconv.FormatBool(f.EOLEnabled)
		if u, err := settings.ParseSourceURL(f.EOLURL); err != nil {
			if f.EOLEnabled || f.EOLURL != "" {
				bad = append(bad, s.l.T("system.error.url", "field", field("system.eol_url")))
			}
		} else {
			kv[settings.KeyEOLURL] = u
		}
	}
	// Forms from before offline mode keep the stored value.
	if _, ok := r.PostForm["offline_form"]; ok {
		kv[settings.KeyOffline] = strconv.FormatBool(f.Offline)
	}
	kv[settings.KeyUpdateEnabled] = strconv.FormatBool(f.UpdateEnabled)
	if u, err := settings.ParseSourceURL(f.UpdateURL); err != nil {
		if f.UpdateEnabled || f.UpdateURL != "" {
			bad = append(bad, s.l.T("system.error.url", "field", field("system.update.url")))
		}
	} else {
		kv[settings.KeyUpdateURL] = u
	}

	if len(bad) > 0 {
		s.renderSystem(w, r, http.StatusBadRequest, strings.Join(bad, " "), f)
		return
	}

	old, err := s.st.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	before := s.sys()
	var changed []string
	for _, k := range settings.SystemKeys {
		if v, ok := kv[k]; ok {
			if ov, had := old[k]; !had || ov != v {
				changed = append(changed, k)
			}
		}
	}
	if err := s.st.SaveSettings(r.Context(), kv); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.o.System.Reload(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	// Only key names are audited; values (the SMTP password) are not.
	s.audit(r, "settings.system_update", "", "changed="+strings.Join(changed, ","))
	msg := s.l.T("common.saved")
	if before.BaseURLString() != s.sys().BaseURLString() {
		msg = s.l.T("system.saved_base_url")
	}
	s.redirect(w, r, "/settings/system", "success", msg)
}

func (s *Server) systemReset(w http.ResponseWriter, r *http.Request) {
	if err := s.st.DeleteSettings(r.Context(), settings.SystemKeys...); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.o.System.Reload(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.system_reset", "", "")
	s.redirect(w, r, "/settings/system", "success", s.l.T("system.reset_done"))
}

// updateCheck runs the new-version check now.
func (s *Server) updateCheck(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/system#updates"
	if s.o.Updates == nil || !s.o.Updates.Status().Enabled {
		s.redirect(w, r, back, "error", s.l.T("system.update.disabled"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	st := s.o.Updates.Check(ctx)
	switch {
	case st.Error != "":
		s.redirect(w, r, back, "error", s.l.T("system.update.checked_failed", "error", st.Error))
	case st.Available():
		s.redirect(w, r, back, "warning", s.l.T("system.update.checked_new", "latest", st.Latest, "current", st.Current))
	default:
		s.redirect(w, r, back, "success", s.l.T("system.update.checked_ok", "current", st.Current))
	}
}

// selfUpdateData feeds the "selfupdate" template.
type selfUpdateData struct {
	Root      pageData
	Available bool // the updater container runs
	Progress  selfupdate.Progress
	Steps     []updateStep
	Log       string
}

// Active reports whether an update is requested or running.
func (v selfUpdateData) Active() bool { return v.Progress.Active }

// Version is the running server version (app.js notices the new one).
func (v selfUpdateData) Version() string { return version.Version }

// FinishedUnix is the finish time of the last update (the banner's close button).
func (v selfUpdateData) FinishedUnix() int64 { return v.Progress.Status.FinishedAt.Unix() }

// ElapsedSeconds is the time since the update began.
func (v selfUpdateData) ElapsedSeconds() int64 { return int64(v.Progress.Elapsed / time.Second) }

// Versions is "from → to" of the running update (empty while queued).
func (v selfUpdateData) Versions() string {
	st := v.Progress.Status
	if v.Progress.Step == selfupdate.StepQueued || st.From == "" {
		return ""
	}
	if st.To == "" {
		return st.From
	}
	return st.From + " → " + st.To
}

// updateStep is one step of the progress list.
type updateStep struct {
	ID    string
	State string // done, current or todo (CSS class is-<state>)
}

// updateSteps marks the steps before the current one as done.
func updateSteps(cur string) []updateStep {
	ids := selfupdate.ProgressSteps()
	at := -1
	for i, id := range ids {
		if id == cur {
			at = i
		}
	}
	out := make([]updateStep, len(ids))
	for i, id := range ids {
		st := "todo"
		switch {
		case i < at:
			st = "done"
		case i == at:
			st = "current"
		}
		out[i] = updateStep{ID: id, State: st}
	}
	return out
}

func (s *Server) selfUpdateView(d pageData) selfUpdateData {
	v := selfUpdateData{Root: d}
	if s.o.SelfUpdate == nil {
		return v
	}
	_, v.Available = s.o.SelfUpdate.Updater()
	v.Progress = s.o.SelfUpdate.Progress()
	// A running update keeps its progress even when the heartbeat pauses.
	v.Available = v.Available || v.Progress.Active
	v.Steps = updateSteps(v.Progress.Step)
	if v.Progress.Step != selfupdate.StepQueued {
		// While queued the file still holds the previous update's output.
		v.Log = s.o.SelfUpdate.Log(16 << 10)
	}
	return v
}

// selfUpdateStart asks the updater container to update the server.
func (s *Server) selfUpdateStart(w http.ResponseWriter, r *http.Request) {
	back := "/settings/system#self-update"
	if s.o.SelfUpdate == nil {
		s.redirect(w, r, back, "error", s.l.T("selfupdate.unavailable"))
		return
	}
	err := s.o.SelfUpdate.Request(sessionFrom(r).user.Email)
	switch {
	case errors.Is(err, selfupdate.ErrUnavailable):
		s.redirect(w, r, back, "error", s.l.T("selfupdate.unavailable"))
		return
	case errors.Is(err, selfupdate.ErrBusy):
		s.redirect(w, r, back, "error", s.l.T("selfupdate.busy"))
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "system.self_update", version.Version, "")
	s.redirect(w, r, back, "success", s.l.T("selfupdate.requested"))
}

// selfUpdateStatus is polled by app.js while an update runs.
func (s *Server) selfUpdateStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"active": false, "version": version.Version}
	if s.o.SelfUpdate != nil {
		p := s.o.SelfUpdate.Progress()
		out = map[string]any{"active": p.Active, "step": p.Step, "stalled": p.Stalled, "state": p.Status.State,
			"from": p.Status.From, "to": p.Status.To, "elapsed": int64(p.Elapsed / time.Second),
			"version": version.Version}
		if p.Step != selfupdate.StepQueued {
			out["log"] = s.o.SelfUpdate.Log(16 << 10)
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}
