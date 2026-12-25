package store

import (
	"strings"
)

// Dialect isolates the SQL dialect differences that were previously spread as
// `driver == "mssql"` branches across the store (OPT3/F21): the UTC "now"
// expression and the LIMIT/OFFSET vs OFFSET...FETCH pagination. Centralizing them
// means a query builder is exercised the same way on both dialects and the UTC
// inconsistency (SYSDATETIME vs SYSUTCDATETIME) is fixed in one place.
//
// Note: the upsert syntax (ON CONFLICT vs MERGE) is intentionally NOT part of this
// interface yet: the MERGE form carries its value placeholders inside the USING
// clause, so the number and order of bound arguments differ between dialects and
// a single generic statement (and arg list) would silently break on one of them.
// Those sites keep their explicit, correct per-dialect form.
type Dialect interface {
	// Now returns the SQL expression for the current UTC timestamp.
	Now() string
	// Page rewrites a base query for limit/offset pagination. On SQL Server the
	// query must already have an ORDER BY (OFFSET...FETCH requires it).
	Page(sql string, limit, offset int, args []any) (string, []any)
}

// sqliteDialect is the SQLite implementation.
type sqliteDialect struct{}

func (sqliteDialect) Now() string { return "CURRENT_TIMESTAMP" }

func (sqliteDialect) Page(sql string, limit, offset int, args []any) (string, []any) {
	if limit <= 0 {
		return sql, args
	}
	sql += " LIMIT ?"
	args = append(args, limit)
	if offset > 0 {
		sql += " OFFSET ?"
		args = append(args, offset)
	}
	return sql, args
}

// mssqlDialect is the SQL Server implementation.
type mssqlDialect struct{}

func (mssqlDialect) Now() string { return "SYSUTCDATETIME()" }

func (mssqlDialect) Page(sql string, limit, offset int, args []any) (string, []any) {
	if limit <= 0 {
		return sql, args
	}
	sql += " OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"
	args = append(args, offset, limit)
	return sql, args
}

// IsMSSQL reports whether the given database driver name targets Microsoft SQL
// Server (T-SQL). Both the legacy "mssql" name and the "sqlserver" name are
// accepted, and the match is case-insensitive and tolerant of a driver string
// that embeds the token (e.g. "azuresqlserver"). This is the single canonical
// predicate for driver-conditional SQL; prefer it over inline
// `driver == "mssql" || driver == "sqlserver"` or
// `strings.Contains(..., "mssql")` branches.
func IsMSSQL(driver string) bool {
	d := strings.ToLower(strings.TrimSpace(driver))
	return strings.Contains(d, "mssql") || strings.Contains(d, "sqlserver")
}

// For returns the Dialect for a database driver name.
func For(driver string) Dialect {
	if IsMSSQL(driver) {
		return mssqlDialect{}
	}
	return sqliteDialect{}
}
