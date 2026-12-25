package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Security notification status values.
const (
	NotificationStatusOpen         = "open"
	NotificationStatusAcknowledged = "acknowledged"
)

// Sensitive audit actions that materialize a reviewable security notification,
// and their severity.
var securityNotificationSeverity = map[string]string{
	"agent.overwrite":          "high",
	"agent.collision":          "high",
	"agent.identity_merge":     "high",
	"agent.reregistration":     "medium",
	"login.failed":             "medium",
	"rollout.gate.blocked":     "medium",
	"rollout.gate.auto_frozen": "high",
	"rollout.gate.force":       "medium",
}

// SecurityNotification is one reviewable security event derived from a
// sensitive audit action (see maybeGenerateSecurityNotification).
type SecurityNotification struct {
	ID              int64
	Fingerprint     string
	Action          string
	Target          string
	Actor           string
	Severity        string
	Details         string
	Status          string
	OccurrenceCount int
	FirstSeen       string
	LastSeen        string
	AcknowledgedBy  string
	AcknowledgedAt  string
	CreatedAt       string
	UpdatedAt       string
}

// SecurityNotificationFilter narrows a ListSecurityNotifications query.
type SecurityNotificationFilter struct {
	Status   string
	Action   string
	Severity string
	Offset   int
	Limit    int
}

// sensitiveSecurityNotification decides whether an audit event (action +
// details) yields a reviewable security notification, and returns its severity.
func sensitiveSecurityNotification(action, details string) (severity string, ok bool) {
	severity, ok = securityNotificationSeverity[action]
	if !ok {
		return "", false
	}
	// The re-registration policy records every attempt (allowed, pending, proof,
	// …). Only the events that need review surface a notification: a refused
	// re-registration (outcome=denied), a failed proof (outcome=proof_failed) or a
	// request that awaits approval (outcome=pending).
	if action == "agent.reregistration" {
		if !strings.Contains(details, "outcome=denied") && !strings.Contains(details, "outcome=proof_failed") && !strings.Contains(details, "outcome=pending") {
			return "", false
		}
	}
	return severity, true
}

// securityNotificationFingerprint derives a stable dedup key from the incident:
// the audit action + target + details. Identical incidents collapse into a
// single notification whose occurrence_count is bumped.
func securityNotificationFingerprint(action, target, details string) string {
	h := sha256.Sum256([]byte(action + "\x00" + target + "\x00" + details))
	return hex.EncodeToString(h[:])
}

// maybeGenerateSecurityNotification is invoked by InsertAudit /
// InsertAuditBeforeAfter for every audit write. It silently ignores events that
// are not sensitive and is best-effort (a failure to materialize the
// notification never breaks the audit write). It no-ops when the
// security_notifications table does not exist (e.g. in unit tests that only
// create the audit table).
func maybeGenerateSecurityNotification(database *sql.DB, driver, userEmail, action, target, details string) {
	severity, sensitive := sensitiveSecurityNotification(action, details)
	if !sensitive {
		return
	}
	now := time.Now().UTC()
	if err := InsertOrBumpSecurityNotification(database, driver, action, target, userEmail, severity, details, now); err != nil {
		if isMissingTable(err) {
			return
		}
		slog.Error(fmt.Sprintf("[NOTIFICATION] Failed to create security notification (%s/%s): %v", action, target, err))
	}
}

// isMissingTable reports whether err is the "table does not exist" error from
// the embedded database (SQLite "no such table", MSSQL "Invalid object name").
func isMissingTable(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such table") ||
		strings.Contains(msg, "invalid object name") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "doesn't exist")
}

// InsertOrBumpSecurityNotification records a reviewable security notification
// from a sensitive audit event. If an open notification with the same
// fingerprint already exists, it bumps occurrence_count and last_seen; if the
// incident was acknowledged, it starts a fresh open notification so it
// resurfaces. This mirrors the error_groups open/acknowledged cycle.
func InsertOrBumpSecurityNotification(database *sql.DB, driver, action, target, actor, severity, details string, now time.Time) error {
	fingerprint := securityNotificationFingerprint(action, target, details)
	first := formatDBTime(now)
	last := formatDBTime(now)

	existingID, err := findOpenNotification(database, driver, fingerprint)
	if err != nil {
		return err
	}
	if existingID != 0 {
		_, err = database.Exec(`UPDATE security_notifications SET occurrence_count = occurrence_count + 1, last_seen = ?, updated_at = ? WHERE id = ?`,
			last, last, existingID)
		return err
	}

	_, err = database.Exec(`INSERT INTO security_notifications (fingerprint, action, target, actor, severity, details, status, occurrence_count, first_seen, last_seen, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
		fingerprint, action, nullIfEmpty(target), nullIfEmpty(actor), nullIfEmpty(severity), nullIfEmpty(details),
		NotificationStatusOpen, first, last, first, last)
	return err
}

// findOpenNotification returns the id of an open notification matching the
// fingerprint, or 0 when there is none.
func findOpenNotification(database *sql.DB, driver, fingerprint string) (int64, error) {
	var id int64
	if isMSSQL() || IsMSSQL(driver) {
		err := database.QueryRow(`SELECT TOP 1 id FROM security_notifications WHERE fingerprint = ? AND status = ? ORDER BY id DESC`,
			fingerprint, NotificationStatusOpen).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return id, err
	}
	err := database.QueryRow(`SELECT id FROM security_notifications WHERE fingerprint = ? AND status = ? ORDER BY id DESC LIMIT 1`,
		fingerprint, NotificationStatusOpen).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// SetSecurityNotificationStatus sets a notification status (open or
// acknowledged) by an admin, recording who/when. Returns rows affected.
func SetSecurityNotificationStatus(database *sql.DB, id int64, status, changedBy string, now time.Time) (int64, error) {
	switch status {
	case NotificationStatusOpen, NotificationStatusAcknowledged:
	default:
		return 0, fmt.Errorf("invalid status %q", status)
	}
	ts := formatDBTime(now)
	var res sql.Result
	var err error
	if status == NotificationStatusAcknowledged {
		res, err = database.Exec(`UPDATE security_notifications SET status = ?, acknowledged_by = ?, acknowledged_at = ?, updated_at = ? WHERE id = ?`,
			status, nullIfEmpty(changedBy), ts, ts, id)
	} else {
		// Reopening clears the acknowledgement metadata.
		res, err = database.Exec(`UPDATE security_notifications SET status = ?, acknowledged_by = NULL, acknowledged_at = NULL, updated_at = ? WHERE id = ?`,
			status, ts, id)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListSecurityNotifications returns a page of notifications matching the filter.
func ListSecurityNotifications(database *sql.DB, f SecurityNotificationFilter) ([]SecurityNotification, error) {
	where, args := securityNotificationWhere(f)
	base := "SELECT id, fingerprint, action, target, actor, severity, details, status, occurrence_count, first_seen, last_seen, acknowledged_by, acknowledged_at, created_at, updated_at FROM security_notifications" + where + " ORDER BY last_seen DESC, id DESC"
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var rows *sql.Rows
	var err error
	if isMSSQL() {
		rows, err = database.Query(base+" OFFSET ? ROWS FETCH NEXT ? ROWS ONLY", append(args, offset, limit)...)
	} else {
		rows, err = database.Query(base+" LIMIT ? OFFSET ?", append(args, limit, offset)...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]SecurityNotification, 0)
	for rows.Next() {
		var n SecurityNotification
		// target, actor, severity and details can be NULL (the insert uses
		// nullIfEmpty), so scan them through sql.NullString to avoid a "converting
		// NULL to string" scan error on rows that predate the value.
		var target, actor, severity, details, first, last, ackBy, ackAt, created, updated sql.NullString
		if err := rows.Scan(&n.ID, &n.Fingerprint, &n.Action, &target, &actor, &severity, &details, &n.Status,
			&n.OccurrenceCount, &first, &last, &ackBy, &ackAt, &created, &updated); err != nil {
			return nil, err
		}
		n.Target = target.String
		n.Actor = actor.String
		n.Severity = severity.String
		n.Details = details.String
		n.FirstSeen = first.String
		n.LastSeen = last.String
		n.AcknowledgedBy = ackBy.String
		n.AcknowledgedAt = ackAt.String
		n.CreatedAt = created.String
		n.UpdatedAt = updated.String
		out = append(out, n)
	}
	return out, rows.Err()
}

// CountSecurityNotifications returns the number of notifications matching the
// filter.
func CountSecurityNotifications(database *sql.DB, f SecurityNotificationFilter) (int, error) {
	where, args := securityNotificationWhere(f)
	var n int
	err := database.QueryRow("SELECT COUNT(*) FROM security_notifications"+where, args...).Scan(&n)
	return n, err
}

// CountOpenSecurityNotifications returns the number of notifications needing
// review (status = open). Used by the notification tray.
func CountOpenSecurityNotifications(database *sql.DB) (int, error) {
	var n int
	err := database.QueryRow(`SELECT COUNT(*) FROM security_notifications WHERE status = ?`, NotificationStatusOpen).Scan(&n)
	return n, err
}

// securityNotificationWhere builds the WHERE clause / args for a filter.
func securityNotificationWhere(f SecurityNotificationFilter) (string, []interface{}) {
	parts := make([]string, 0)
	args := make([]interface{}, 0)
	if f.Status != "" {
		parts = append(parts, "status = ?")
		args = append(args, f.Status)
	}
	if f.Action != "" {
		parts = append(parts, "action = ?")
		args = append(args, f.Action)
	}
	if f.Severity != "" {
		parts = append(parts, "severity = ?")
		args = append(args, f.Severity)
	}
	if len(parts) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(parts, " AND "), args
}
