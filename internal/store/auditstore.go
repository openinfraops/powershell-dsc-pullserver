package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// AuditStore is the injected data-access handle for audit-trail reads and
// exports (OPT6/F24). A handler receives the store and calls its methods instead
// of reaching for the process-wide db.Shared() pool, so an audit handler holds no
// sql.DB handle and runs no SQL of its own. The dialect-aware WHERE building
// (search, users/actions filters, date range) lives here.
type AuditStore struct {
	db     *sql.DB
	driver string
}

// NewAuditStore builds the store for a connection pool and driver. driver must be
// one of "sqlite", "mssql"/"sqlserver"; an empty value falls back to the
// configured driver (or to the sqlite-compatible path when no configuration is
// loaded, which is the case in unit tests whose schema is sqlite).
func NewAuditStore(dbConn *sql.DB, driver string) *AuditStore {
	if driver == "" && config.Current != nil {
		driver = config.Current.Database.Driver
	}
	return &AuditStore{db: dbConn, driver: driver}
}

// DB exposes the underlying pool to request-aware helpers that live in the
// handler packages. The returned handle is owned by the store and must never be
// closed by a handler.
func (s *AuditStore) DB() *sql.DB { return s.db }

// AuditFilter carries the (already-parsed) filters of the audit list/export. The
// store builds the dialect-aware WHERE/ORDER and pagination from it.
type AuditFilter struct {
	Search      string
	Users       []string
	Actions     []string
	DateFrom    time.Time
	HasDateFrom bool
	DateTo      time.Time
	HasDateTo   bool
	AfterID     int64
	OrderBy     string
	OrderDir    string
	Limit       int
	Offset      int
}

func auditLowerExpr(driver, column string) string {
	if IsMSSQL(driver) {
		return "LOWER(ISNULL(" + column + ", ''))"
	}
	return "LOWER(COALESCE(" + column + ", ''))"
}

func auditInClause(field string, count int) string {
	if count <= 0 {
		return ""
	}
	placeholders := make([]string, count)
	for i := range placeholders {
		placeholders[i] = "?"
	}
	return field + " IN (" + strings.Join(placeholders, ",") + ")"
}

func auditSearchClause(driver string) string {
	if IsMSSQL(driver) {
		return `LOWER(ISNULL(user_email, '')) LIKE ? OR
			LOWER(ISNULL(action, '')) LIKE ? OR
			LOWER(ISNULL(target, '')) LIKE ? OR
			LOWER(ISNULL(details, '')) LIKE ? OR
			LOWER(CONVERT(NVARCHAR(30), created_at, 120)) LIKE ?`
	}
	return `LOWER(COALESCE(user_email, '')) LIKE ? OR
		LOWER(COALESCE(action, '')) LIKE ? OR
		LOWER(COALESCE(target, '')) LIKE ? OR
		LOWER(COALESCE(details, '')) LIKE ? OR
		LOWER(COALESCE(CAST(created_at AS TEXT), '')) LIKE ?`
}

func auditDateFilterArg(driver string, t time.Time) interface{} {
	if IsMSSQL(driver) {
		return t.UTC()
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

// where builds the dialect-aware WHERE clause and its args from a filter.
func (s *AuditStore) where(f AuditFilter) (string, []interface{}) {
	whereParts := make([]string, 0)
	args := make([]interface{}, 0)
	driver := s.driver

	if len(f.Users) > 0 {
		whereParts = append(whereParts, auditInClause(auditLowerExpr(driver, "user_email"), len(f.Users)))
		for _, u := range f.Users {
			args = append(args, strings.ToLower(u))
		}
	}
	if len(f.Actions) > 0 {
		whereParts = append(whereParts, auditInClause(auditLowerExpr(driver, "action"), len(f.Actions)))
		for _, a := range f.Actions {
			args = append(args, strings.ToLower(a))
		}
	}
	if f.HasDateFrom {
		whereParts = append(whereParts, "created_at >= ?")
		args = append(args, auditDateFilterArg(driver, f.DateFrom))
	}
	if f.HasDateTo {
		whereParts = append(whereParts, "created_at <= ?")
		args = append(args, auditDateFilterArg(driver, f.DateTo))
	}
	if f.AfterID > 0 {
		whereParts = append(whereParts, "id > ?")
		args = append(args, f.AfterID)
	}
	if f.Search != "" {
		like := "%" + strings.ToLower(f.Search) + "%"
		whereParts = append(whereParts, auditSearchClause(driver))
		args = append(args, like, like, like, like, like)
	}

	whereClause := ""
	if len(whereParts) > 0 {
		whereClause = " WHERE " + strings.Join(whereParts, " AND ")
	}
	return whereClause, args
}

// ListAudit returns the paginated audit rows plus the total and filtered counts.
// The returned slice is bounded to Limit+1 so the caller can detect "has more";
// the caller truncates to Limit.
func (s *AuditStore) ListAudit(f AuditFilter) ([]schema.Audit, int64, int64, error) {
	var total int64
	if err := s.db.QueryRow("SELECT COUNT(*) FROM audit").Scan(&total); err != nil {
		return nil, 0, 0, err
	}
	filteredTotal := total
	whereClause, args := s.where(f)
	if whereClause != "" {
		if err := s.db.QueryRow("SELECT COUNT(*) FROM audit"+whereClause, args...).Scan(&filteredTotal); err != nil {
			return nil, 0, 0, err
		}
	}

	orderBy := f.OrderBy
	if orderBy == "" {
		orderBy = "created_at"
	}
	orderDir := f.OrderDir
	if orderDir == "" {
		orderDir = "DESC"
	}
	orderClause := " ORDER BY " + orderBy + " " + orderDir

	limit := f.Limit
	if limit <= 0 {
		limit = 20
	}
	var query string
	var queryArgs []interface{}
	if IsMSSQL(s.driver) {
		query = fmt.Sprintf("SELECT id, user_email, action, target, details, before_value, after_value, ip_address, created_at FROM audit%s%s OFFSET ? ROWS FETCH NEXT ? ROWS ONLY", whereClause, orderClause)
		queryArgs = append(append([]interface{}{}, args...), f.Offset, limit+1)
	} else {
		query = "SELECT id, user_email, action, target, details, before_value, after_value, ip_address, created_at FROM audit" + whereClause + orderClause + " LIMIT ? OFFSET ?"
		queryArgs = append(append([]interface{}{}, args...), limit+1, f.Offset)
	}

	rows, err := s.db.Query(query, queryArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()

	items := make([]schema.Audit, 0)
	for rows.Next() {
		var a schema.Audit
		if err := rows.Scan(&a.ID, &a.UserEmail, &a.Action, &a.Target, &a.Details, &a.BeforeValue, &a.AfterValue, &a.IPAddress, &a.CreatedAt); err != nil {
			return nil, 0, 0, err
		}
		items = append(items, a)
	}
	return items, total, filteredTotal, rows.Err()
}

// Options returns the distinct users and actions present in the audit trail.
func (s *AuditStore) Options() ([]string, []string, error) {
	users := make([]string, 0)
	userRows, err := s.db.Query("SELECT DISTINCT user_email FROM audit WHERE user_email IS NOT NULL AND user_email <> '' ORDER BY user_email")
	if err != nil {
		return nil, nil, err
	}
	for userRows.Next() {
		var v string
		if err := userRows.Scan(&v); err == nil {
			users = append(users, v)
		}
	}
	userRows.Close()
	if err := userRows.Err(); err != nil {
		return nil, nil, err
	}

	actions := make([]string, 0)
	actionRows, err := s.db.Query("SELECT DISTINCT action FROM audit WHERE action IS NOT NULL AND action <> '' ORDER BY action")
	if err != nil {
		return nil, nil, err
	}
	for actionRows.Next() {
		var v string
		if err := actionRows.Scan(&v); err == nil {
			actions = append(actions, v)
		}
	}
	actionRows.Close()
	if err := actionRows.Err(); err != nil {
		return nil, nil, err
	}
	return users, actions, nil
}

// AuditCSVRow is one row of the CSV audit export.
type AuditCSVRow struct {
	Email, Action, Target, Details, CreatedAt string
}

// ExportCSV returns the filtered audit rows for the CSV export.
func (s *AuditStore) ExportCSV(f AuditFilter) ([]AuditCSVRow, error) {
	whereClause, args := s.where(f)
	query := "SELECT user_email, action, target, details, created_at FROM audit" + whereClause + " ORDER BY created_at DESC"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AuditCSVRow, 0)
	for rows.Next() {
		var r AuditCSVRow
		if err := rows.Scan(&r.Email, &r.Action, &r.Target, &r.Details, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ExportJSON returns the filtered audit rows for the JSON export (ordered by id
// ascending so a consumer can paginate with after_id).
func (s *AuditStore) ExportJSON(f AuditFilter) ([]schema.Audit, error) {
	whereClause, args := s.where(f)
	query := "SELECT id, user_email, action, target, details, before_value, after_value, ip_address, created_at FROM audit" + whereClause + " ORDER BY id ASC"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]schema.Audit, 0)
	for rows.Next() {
		var a schema.Audit
		if err := rows.Scan(&a.ID, &a.UserEmail, &a.Action, &a.Target, &a.Details, &a.BeforeValue, &a.AfterValue, &a.IPAddress, &a.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, a)
	}
	return items, rows.Err()
}

// AgentAudit returns the most recent modification history of a node (matched by
// its id in the audit details, case-insensitive), newest first. It honours the
// dialect (LIMIT n on SQLite, OFFSET 0 ROWS FETCH NEXT n ROWS ONLY on SQL Server).
func (s *AuditStore) AgentAudit(agentID string, limit int) ([]schema.Audit, error) {
	like := "%" + strings.ToLower(agentID) + "%"
	var query string
	var args []interface{}
	if IsMSSQL(s.driver) {
		query = `SELECT id, user_email, action, target, details, COALESCE(before_value, ''), COALESCE(after_value, ''), ip_address, created_at
			FROM audit WHERE LOWER(COALESCE(details, '')) LIKE ?
			ORDER BY created_at DESC OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
		args = []interface{}{like, limit}
	} else {
		query = `SELECT id, user_email, action, target, details, COALESCE(before_value, ''), COALESCE(after_value, ''), ip_address, created_at
			FROM audit WHERE LOWER(COALESCE(details, '')) LIKE ?
			ORDER BY created_at DESC LIMIT ?`
		args = []interface{}{like, limit}
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]schema.Audit, 0)
	for rows.Next() {
		var a schema.Audit
		if err := rows.Scan(&a.ID, &a.UserEmail, &a.Action, &a.Target, &a.Details, &a.BeforeValue, &a.AfterValue, &a.IPAddress, &a.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, a)
	}
	return items, rows.Err()
}
