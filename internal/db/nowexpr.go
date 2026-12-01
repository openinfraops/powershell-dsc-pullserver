package db

import "strings"

// NowExpr returns the SQL expression for the current UTC timestamp, consistent
// across drivers.
//
//   - SQLite: CURRENT_TIMESTAMP already returns UTC time.
//   - MSSQL: CURRENT_TIMESTAMP (≡ GETDATE()) returns the server LOCAL time,
//     which shifts all timestamps by the server's UTC offset (e.g. +1 h in
//     France in winter) compared to the front-end display that assumes UTC. So
//     GETUTCDATE() is used.
//
// The display (web/js parseUtc) and the scheduler (time.Now().UTC()) already
// assume UTC storage; this function aligns the MSSQL persistence layer on it.
func NowExpr(driver string) string {
	if d := strings.ToLower(driver); d == "mssql" || d == "sqlserver" {
		return "GETUTCDATE()"
	}
	return "CURRENT_TIMESTAMP"
}
