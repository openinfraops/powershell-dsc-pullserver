package store

import (
	"database/sql"
	"errors"
	"strings"
)

// errMSSQLOutputNotSupported reports an INSERT that is not the supported
// `INSERT INTO t (cols) VALUES (?...)` shape, so OUTPUT INSERTED.id cannot be
// applied. Every production caller uses that shape.
var errMSSQLOutputNotSupported = errors.New("store: mssql insert-returning-id requires an INSERT ... VALUES statement")

// insertReturningIDSuffix is applied to a simple `INSERT INTO t (cols) VALUES
// (?...)` statement to return the generated row id. go-mssqldb does not support
// sql.Result.LastInsertId (it returns an error), and `; SELECT SCOPE_IDENTITY()`
// is unreliable under the driver's `?`->`@pN` rewriting (it can return NULL when
// a multi-statement batch is parsed separately, e.g. after a UNIQUE violation),
// so the id is read with the canonical `OUTPUT INSERTED.<key>` clause, which is a
// single statement and returns exactly one row.
//
// The driver is read from config.Current (via isMSSQL), matching the production
// app, which always sets config.Current at start-up. The store unit tests run
// against SQLite with config.Current unset or driver empty, so isMSSQL() is
// false there and the SQLite path is used.
func InsertReturningID(database *sql.DB, query string, args ...interface{}) (int64, error) {
	if isMSSQL() {
		return insertReturningIDMSSQL(database, query, args...)
	}
	res, err := database.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// InsertReturningIDTx is InsertReturningID scoped to an existing transaction, so
// the generated id and the rest of the transaction commit (or roll back) as one.
func InsertReturningIDTx(tx *sql.Tx, query string, args ...interface{}) (int64, error) {
	if isMSSQL() {
		return insertReturningIDMSSQLTx(tx, query, args...)
	}
	res, err := tx.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// insertReturningIDMSSQL wraps a plain INSERT with OUTPUT INSERTED.id and scans
// the returned identity. It only supports INSERT statements of the form
// `INSERT INTO t (cols) VALUES (?...)`, which is every production caller.
func insertReturningIDMSSQL(database *sql.DB, query string, args ...interface{}) (int64, error) {
	q, err := mssqlOutputQuery(query)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := database.QueryRow(q, args...).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func insertReturningIDMSSQLTx(tx *sql.Tx, query string, args ...interface{}) (int64, error) {
	q, err := mssqlOutputQuery(query)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRow(q, args...).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

// mssqlOutputQuery rewrites `INSERT INTO t (c1,c2) VALUES (?...)` into
// `INSERT INTO t (c1,c2) OUTPUT INSERTED.id VALUES (?...)`. The caller must have
// a table whose identity column is named "id" (every production caller does).
func mssqlOutputQuery(query string) (string, error) {
	idx := strings.Index(strings.ToLower(query), "values")
	if idx < 0 {
		return "", errMSSQLOutputNotSupported
	}
	return query[:idx] + " OUTPUT INSERTED.id " + query[idx:], nil
}
