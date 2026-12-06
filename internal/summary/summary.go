// Package summary builds the periodic management summary: a weekly or
// monthly overview of the fleet (security score, open vulnerabilities,
// remediation, update jobs, SLA) sent by email with a PDF attachment.
package summary

import (
	"context"
	"strconv"
	"strings"
	"time"

	"netio.patchman/internal/i18n"
	"netio.patchman/internal/store"
	"netio.patchman/internal/timeutil"
)

// Summary kinds (setting email.summary).
const (
	Off     = "off"
	Weekly  = "weekly"
	Monthly = "monthly"
)

// Kinds lists the choices in form order.
var Kinds = []string{Off, Weekly, Monthly}

// Valid reports whether kind is a known summary kind.
func Valid(kind string) bool { return kind == Off || kind == Weekly || kind == Monthly }

// SendHour is the hour (display zone) a period ends and its summary is sent:
// Monday 08:00 for weekly, the 1st of the month 08:00 for monthly summaries.
const SendHour = 8

// Period returns the latest weekly or monthly period that ended at or before
// now in loc.
func Period(kind string, now time.Time, loc *time.Location) (from, to time.Time) {
	lt := now.In(loc)
	switch kind {
	case Monthly:
		to = time.Date(lt.Year(), lt.Month(), 1, SendHour, 0, 0, 0, loc)
		if to.After(lt) {
			to = to.AddDate(0, -1, 0)
		}
		return to.AddDate(0, -1, 0), to
	default:
		back := (int(lt.Weekday()) + 6) % 7 // days since Monday
		to = time.Date(lt.Year(), lt.Month(), lt.Day()-back, SendHour, 0, 0, 0, loc)
		if to.After(lt) {
			to = to.AddDate(0, 0, -7)
		}
		return to.AddDate(0, 0, -7), to
	}
}

// Report is the data of one summary.
type Report struct {
	Kind        string
	From, To    time.Time
	GeneratedAt time.Time
	Fleet       store.FleetStats
	Score       store.ScoreStats
	// Start is the daily snapshot taken just before the period began
	// (HasStart false on new installations).
	Start    store.Snapshot
	HasStart bool
	Open     store.SeverityCounts // CVEs with active findings now
	KEV      int
	Flow     store.Flow
	Jobs     map[string]int
	// OverdueFindings/OverdueCVEs are past their SLA deadline now.
	OverdueFindings, OverdueCVEs int
	TopHosts                     []store.Host
}

// Build collects the report for [from, to). Background work: no group scope.
func Build(ctx context.Context, st *store.Store, kind string, from, to time.Time, sla store.SLA, offlineAfter time.Duration) (Report, error) {
	r := Report{Kind: kind, From: from, To: to, GeneratedAt: timeutil.Now()}
	var err error
	if r.Fleet, err = st.FleetStats(ctx, offlineAfter); err != nil {
		return r, err
	}
	if r.Score, err = st.FleetScore(ctx); err != nil {
		return r, err
	}
	if r.Open, r.KEV, err = st.SeverityCountsFor(ctx, 0); err != nil {
		return r, err
	}
	// The snapshot of a UTC day holds that day's last state: the period's
	// start is the newest snapshot of a day that ended before from.
	snaps, err := st.Snapshots(ctx, from.Add(-72*time.Hour), from)
	if err != nil {
		return r, err
	}
	for _, sn := range snaps {
		if !sn.Day.Add(24 * time.Hour).After(from) {
			r.Start, r.HasStart = sn, true
		}
	}
	if r.Flow, err = st.FindingFlow(ctx, from, to, 0); err != nil {
		return r, err
	}
	if r.Jobs, err = st.JobCounts(ctx, from, to, 0); err != nil {
		return r, err
	}
	if r.OverdueFindings, r.OverdueCVEs, err = st.OverdueCounts(ctx, sla); err != nil {
		return r, err
	}
	r.TopHosts, err = st.TopVulnerableHosts(ctx, 10)
	return r, err
}

// FailedJobs counts jobs of the period that did not succeed.
func (r Report) FailedJobs() int {
	return r.Jobs["failed"] + r.Jobs["timed_out"]
}

// Line is one metric of the summary, already localized.
type Line struct {
	Label  string
	Now    string
	Start  string // value at the start of the period, "" when unknown
	Change string // signed difference, "" when unknown or not comparable
}

// Section is a titled group of lines. Compare sections hold states (now
// and at the start of the period); the others count events of the period.
type Section struct {
	Title   string
	Compare bool
	Lines   []Line
}

// Text renders the report's localized texts.
type Text struct {
	L i18n.Localizer
	F timeutil.Formatter
}

// Title is the summary's title ("Weekly management summary").
func (t Text) Title(kind string) string { return t.L.T("summary.title." + kind) }

// PeriodText is the period with its start and end time.
func (t Text) PeriodText(r Report) string {
	return t.F.DateTime(r.From) + " – " + t.F.DateTime(r.To)
}

func (t Text) number(v float64) string {
	return strings.Replace(strconv.FormatFloat(v, 'f', 1, 64), ".", t.L.T("number.decimal"), 1)
}

func change(now, start int) string {
	switch d := now - start; {
	case d > 0:
		return "+" + strconv.Itoa(d)
	case d < 0:
		return "−" + strconv.Itoa(-d)
	}
	return "0"
}

// Sections returns the metrics in display order.
func (t Text) Sections(r Report) []Section {
	l := t.L
	cmp := func(label string, now, start int, known bool) Line {
		ln := Line{Label: label, Now: strconv.Itoa(now)}
		if known {
			ln.Start, ln.Change = strconv.Itoa(start), change(now, start)
		}
		return ln
	}
	score := Line{Label: l.T("summary.score"), Now: "—"}
	if r.Score.Avg >= 0 {
		score.Now = strconv.Itoa(r.Score.Avg)
		if r.HasStart && r.Start.SecurityScore >= 0 {
			score.Start, score.Change = strconv.Itoa(r.Start.SecurityScore), change(r.Score.Avg, r.Start.SecurityScore)
		}
	}
	minScore := Line{Label: l.T("summary.score_min"), Now: "—"}
	if r.Score.Min >= 0 {
		minScore.Now = strconv.Itoa(r.Score.Min)
	}
	risk := Section{Title: l.T("summary.section.risk"), Compare: true, Lines: []Line{
		score, minScore,
		cmp(l.T("summary.critical"), r.Open.Critical, r.Start.Sev.Critical, r.HasStart),
		cmp(l.T("summary.high"), r.Open.High, r.Start.Sev.High, r.HasStart),
		cmp(l.T("summary.kev"), r.KEV, r.Start.KEV, r.HasStart),
		cmp(l.T("summary.open_cves"), r.Open.Total(), r.Start.Sev.Total(), r.HasStart),
		{Label: l.T("summary.overdue"), Now: l.T("summary.overdue_value", "findings", r.OverdueFindings, "cves", r.OverdueCVEs)},
	}}
	fix := "—"
	if r.Flow.Resolved > 0 {
		fix = l.T("summary.days", "days", t.number(r.Flow.MeanFix.Hours()/24))
	}
	jobsTotal := 0
	for _, n := range r.Jobs {
		jobsTotal += n
	}
	work := Section{Title: l.T("summary.section.remediation"), Lines: []Line{
		{Label: l.T("summary.opened"), Now: strconv.Itoa(r.Flow.Opened)},
		{Label: l.T("summary.resolved"), Now: strconv.Itoa(r.Flow.Resolved)},
		{Label: l.T("summary.mean_fix"), Now: fix},
		{Label: l.T("summary.jobs"), Now: strconv.Itoa(jobsTotal)},
		{Label: l.T("summary.jobs_succeeded"), Now: strconv.Itoa(r.Jobs["succeeded"])},
		{Label: l.T("summary.jobs_partial"), Now: strconv.Itoa(r.Jobs["partial"])},
		{Label: l.T("summary.jobs_failed"), Now: strconv.Itoa(r.FailedJobs())},
	}}
	fleet := Section{Title: l.T("summary.section.fleet"), Compare: true, Lines: []Line{
		cmp(l.T("summary.hosts"), r.Fleet.Hosts, r.Start.Hosts, r.HasStart),
		{Label: l.T("summary.offline"), Now: strconv.Itoa(r.Fleet.Offline + r.Fleet.NeverSeen)},
		cmp(l.T("summary.security_updates"), r.Fleet.SecurityUpdates, r.Start.SecurityUpdates, r.HasStart),
		{Label: l.T("summary.hosts_with_security_updates"), Now: strconv.Itoa(r.Fleet.HostsWithSecUpdates)},
		cmp(l.T("summary.reboot"), r.Fleet.RebootRequired, r.Start.RebootRequired, r.HasStart),
	}}
	return []Section{risk, work, fleet}
}

// HostLine is one row of the riskiest hosts.
func (t Text) HostLine(h store.Host) []string {
	score := "—"
	if h.SecurityScore >= 0 {
		score = strconv.Itoa(h.SecurityScore)
	}
	return []string{h.Hostname, score, strconv.Itoa(h.Vulns.Critical), strconv.Itoa(h.Vulns.High), strconv.Itoa(h.SecurityUpdateCount)}
}

// HostHead is the header of the riskiest hosts table.
func (t Text) HostHead() []string {
	l := t.L
	return []string{l.T("summary.host"), l.T("summary.host_score"), l.T("summary.critical_short"), l.T("summary.high_short"), l.T("summary.security_updates_short")}
}

// FileName is the PDF attachment's name.
func (t Text) FileName(r Report) string {
	return t.L.T("summary.filename", "date", r.To.In(t.F.Location()).Format("2006-01-02"))
}
