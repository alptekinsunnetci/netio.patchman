package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"netio.patchman/internal/vuln"
)

// RiskRule accepts (or marks as false positive) every open finding that
// matches it. Findings a user changed by hand (status_changed_by set) are
// left alone; known exploited vulnerabilities only with IncludeKEV.
type RiskRule struct {
	ID             int64
	Name           string
	CVEPattern     string // glob, "" = any
	PackagePattern string // glob, "" = any
	GroupID        int64  // 0 = all hosts
	GroupName      string
	MaxSeverity    string // "" = any; else this severity and lower
	IncludeKEV     bool
	Status         string // StatusAcceptedRisk or StatusFalsePositive
	Note           string
	ExpiresAt      time.Time // zero = no end; accepted findings reopen then
	Enabled        bool
	CreatedBy      string
	CreatedByID    int64
	CreatedAt      time.Time
	AppliedCount   int
	LastAppliedAt  time.Time
	// Findings is the number of findings the rule currently holds.
	Findings int
}

// Expired reports whether the rule's term ended.
func (r RiskRule) Expired(now time.Time) bool {
	return !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt)
}

// Active reports whether the rule applies to new findings.
func (r RiskRule) Active(now time.Time) bool { return r.Enabled && !r.Expired(now) }

// ruleSeverities lists severities from the lowest up. A limit never covers
// "unknown": a finding without a rating only matches rules for any severity.
var ruleSeverities = []string{string(vuln.SeverityNone), string(vuln.SeverityLow), string(vuln.SeverityMedium), string(vuln.SeverityHigh), string(vuln.SeverityCritical)}

// RiskRuleSeverities are the choices for a rule's highest severity.
var RiskRuleSeverities = []string{string(vuln.SeverityLow), string(vuln.SeverityMedium), string(vuln.SeverityHigh), string(vuln.SeverityCritical)}

// ValidMaxSeverity reports whether s is "" (any) or a rule severity limit.
func ValidMaxSeverity(s string) bool {
	if s == "" {
		return true
	}
	for _, v := range RiskRuleSeverities {
		if v == s {
			return true
		}
	}
	return false
}

// severitiesUpTo returns the severities at or below max.
func severitiesUpTo(max string) []string {
	for i, v := range ruleSeverities {
		if v == max {
			return ruleSeverities[:i+1]
		}
	}
	return ruleSeverities
}

// globLike turns a case-insensitive glob (* and ?) into a LIKE pattern with
// backslash escapes.
func globLike(glob string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(glob) {
		switch r {
		case '*':
			b.WriteByte('%')
		case '?':
			b.WriteByte('_')
		case '%', '_', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

const riskRuleSelect = `SELECT r.id, r.name, r.cve_pattern, r.package_pattern, COALESCE(r.group_id, 0), COALESCE(g.name, ''), r.max_severity, r.include_kev,
 r.status, r.note, r.expires_at, r.enabled, COALESCE(u.name, ''), COALESCE(r.created_by, 0), r.created_at, r.applied_count, r.last_applied_at,
 (SELECT COUNT(*) FROM findings f WHERE f.risk_rule_id = r.id AND f.status IN ('accepted_risk','false_positive'))
 FROM risk_rules r LEFT JOIN host_groups g ON g.id = r.group_id LEFT JOIN users u ON u.id = r.created_by`

func scanRiskRule(row interface{ Scan(...any) error }) (RiskRule, error) {
	var r RiskRule
	var kev, enabled int
	var expires, created, applied int64
	err := row.Scan(&r.ID, &r.Name, &r.CVEPattern, &r.PackagePattern, &r.GroupID, &r.GroupName, &r.MaxSeverity, &kev,
		&r.Status, &r.Note, &expires, &enabled, &r.CreatedBy, &r.CreatedByID, &created, &r.AppliedCount, &applied, &r.Findings)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	r.IncludeKEV, r.Enabled = kev == 1, enabled == 1
	r.ExpiresAt, r.CreatedAt, r.LastAppliedAt = fromTS(expires), fromTS(created), fromTS(applied)
	return r, err
}

// ListRiskRules returns every rule, newest first.
func (s *Store) ListRiskRules(ctx context.Context) ([]RiskRule, error) {
	rows, err := s.db.QueryContext(ctx, riskRuleSelect+` ORDER BY r.created_at DESC, r.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RiskRule
	for rows.Next() {
		r, err := scanRiskRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RiskRuleByID returns one rule.
func (s *Store) RiskRuleByID(ctx context.Context, id int64) (RiskRule, error) {
	return scanRiskRule(s.db.QueryRowContext(ctx, riskRuleSelect+` WHERE r.id = ?`, id))
}

// CreateRiskRule stores a rule.
func (s *Store) CreateRiskRule(ctx context.Context, r RiskRule, userID int64) (int64, error) {
	return insertID(ctx, s.db, `INSERT INTO risk_rules (name, cve_pattern, package_pattern, group_id, max_severity, include_kev, status, note, expires_at, enabled, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		strings.TrimSpace(r.Name), r.CVEPattern, r.PackagePattern, nullID(r.GroupID), r.MaxSeverity, boolInt(r.IncludeKEV), r.Status,
		truncate(r.Note, 1000), ts(r.ExpiresAt), boolInt(r.Enabled), nullID(userID), now())
}

// SetRiskRuleEnabled pauses or resumes a rule. Findings it already holds
// keep their status.
func (s *Store) SetRiskRuleEnabled(ctx context.Context, id int64, enabled bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE risk_rules SET enabled = ? WHERE id = ?`, boolInt(enabled), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteRiskRule removes a rule and reopens the findings it holds; it
// returns how many were reopened.
func (s *Store) DeleteRiskRule(ctx context.Context, id int64) (int64, error) {
	var reopened int64
	err := s.tx(ctx, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE findings SET status = 'open', status_note = '', status_changed_by = NULL, status_expires_at = 0, risk_rule_id = NULL
			WHERE risk_rule_id = ? AND status IN ('accepted_risk','false_positive')`, id)
		if err != nil {
			return err
		}
		reopened, _ = res.RowsAffected()
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET risk_rule_id = NULL WHERE risk_rule_id = ?`, id); err != nil {
			return err
		}
		res, err = tx.ExecContext(ctx, `DELETE FROM risk_rules WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
	return reopened, err
}

type execQueryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ApplyRiskRules applies every active rule to the open findings of a host
// (0 = all hosts) and returns the number of findings changed.
func (s *Store) ApplyRiskRules(ctx context.Context, hostID int64) (int64, error) {
	var total int64
	err := s.tx(ctx, func(tx *Tx) error {
		var err error
		total, err = applyRiskRules(ctx, tx, hostID)
		return err
	})
	return total, err
}

func applyRiskRules(ctx context.Context, q execQueryer, hostID int64) (int64, error) {
	n := now()
	rows, err := q.QueryContext(ctx, `SELECT id, cve_pattern, package_pattern, COALESCE(group_id, 0), max_severity, include_kev, status, note, expires_at, COALESCE(created_by, 0)
		FROM risk_rules WHERE enabled = 1 AND (expires_at = 0 OR expires_at > ?) ORDER BY id`, n)
	if err != nil {
		return 0, err
	}
	type rule struct {
		id, group, expires, by int64
		cve, pkg, sev, status  string
		note                   string
		kev                    int
	}
	var rules []rule
	for rows.Next() {
		var r rule
		if err := rows.Scan(&r.id, &r.cve, &r.pkg, &r.group, &r.sev, &r.kev, &r.status, &r.note, &r.expires, &r.by); err != nil {
			rows.Close()
			return 0, err
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	var total int64
	for _, r := range rules {
		where := ` WHERE status = 'open' AND status_changed_by IS NULL`
		var args []any
		if hostID != 0 {
			where += ` AND host_id = ?`
			args = append(args, hostID)
		}
		if r.cve != "" {
			where += ` AND lower(cve_id) LIKE ? ESCAPE '\'`
			args = append(args, globLike(r.cve))
		}
		if r.pkg != "" {
			where += ` AND lower(package_name) LIKE ? ESCAPE '\'`
			args = append(args, globLike(r.pkg))
		}
		if r.group != 0 {
			where += ` AND host_id IN (SELECT m.host_id FROM host_group_members m WHERE m.group_id = ?)`
			args = append(args, r.group)
		}
		if r.sev != "" {
			sevs := severitiesUpTo(r.sev)
			where += ` AND cve_id IN (SELECT v.cve_id FROM vulnerabilities v WHERE v.severity IN (?` + strings.Repeat(", ?", len(sevs)-1) + `))`
			for _, sv := range sevs {
				args = append(args, sv)
			}
		}
		if r.kev == 0 {
			where += ` AND cve_id NOT IN (SELECT k.cve_id FROM kev k)`
		}
		expires := int64(0)
		if r.status == StatusAcceptedRisk {
			expires = r.expires
		}
		res, err := q.ExecContext(ctx, `UPDATE findings SET status = ?, status_note = ?, status_changed_by = ?, status_expires_at = ?, risk_rule_id = ?`+where,
			append([]any{r.status, r.note, nullID(r.by), expires, r.id}, args...)...)
		if err != nil {
			return total, err
		}
		changed, _ := res.RowsAffected()
		if changed > 0 {
			if _, err := q.ExecContext(ctx, `UPDATE risk_rules SET applied_count = applied_count + ?, last_applied_at = ? WHERE id = ?`, changed, n, r.id); err != nil {
				return total, err
			}
			total += changed
		}
	}
	return total, nil
}
