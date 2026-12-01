package db

import (
	"database/sql"
	"fmt"
	"strings"
)

// RunIndexMaintenance optimizes indexes (and, for SQLite, optionally compacts the
// file). The behavior depends on the driver:
//
//   - SQLite: PRAGMA optimize (ANALYZE + recommended optimizations), then
//     REINDEX (rebuilding all indexes). If vacuum is true, a VACUUM is run last
//     to reclaim free pages — this requires exclusive access to the file and can
//     block the pull-server while it runs: it therefore stays optional
//     (index_maintenance_vacuum, default false).
//   - MSSQL: ALTER INDEX ... REORGANIZE on every user index. This is an online,
//     low-locking operation (preferable to the offline REBUILD), suited to
//     sharing the connection pool with the HTTP server. The vacuum parameter is
//     ignored.
func RunIndexMaintenance(database *sql.DB, driver string, vacuum bool) (string, error) {
	driver = strings.ToLower(driver)
	switch driver {
	case "mssql", "sqlserver":
		return runMSSQLIndexMaintenance(database)
	default:
		return runSQLiteIndexMaintenance(database, vacuum)
	}
}

// runSQLiteIndexMaintenance runs PRAGMA optimize then REINDEX (always) and, if
// vacuum is true, VACUUM (exclusive, optional).
func runSQLiteIndexMaintenance(database *sql.DB, vacuum bool) (string, error) {
	// PRAGMA optimize runs ANALYZE and enables the recommended optimizations.
	// It returns no result set: it is executed via Exec.
	if _, err := database.Exec(`PRAGMA optimize;`); err != nil {
		return "", fmt.Errorf("PRAGMA optimize: %w", err)
	}
	// REINDEX rebuilds all indexes of all tables.
	if _, err := database.Exec(`REINDEX;`); err != nil {
		return "", fmt.Errorf("REINDEX: %w", err)
	}

	msg := "Index maintenance: PRAGMA optimize + REINDEX ok"
	if vacuum {
		freeBefore, err := sqliteFreelistCount(database)
		if err != nil {
			freeBefore = -1
		}
		// VACUUM requires an exclusive lock: if the pull-server handles
		// concurrent requests, it may fail (SQLITE_BUSY). The error is then
		// propagated and logged as a task failure.
		if _, err := database.Exec(`VACUUM;`); err != nil {
			return "", fmt.Errorf("VACUUM: %w", err)
		}
		freeAfter, err := sqliteFreelistCount(database)
		if err != nil {
			freeAfter = -1
		}
		msg = fmt.Sprintf("Index maintenance: PRAGMA optimize + REINDEX + VACUUM ok, free_pages %d -> %d", freeBefore, freeAfter)
	}
	return msg, nil
}

// runMSSQLIndexMaintenance reorganizes (online) every user index.
func runMSSQLIndexMaintenance(database *sql.DB) (string, error) {
	rows, err := database.Query(`
		SELECT s.name AS schema_name, t.name AS table_name, i.name AS index_name
		FROM sys.indexes i
		JOIN sys.tables t ON t.object_id = i.object_id
		JOIN sys.schemas s ON s.schema_id = t.schema_id
		WHERE i.type > 0 AND t.is_ms_shipped = 0
		ORDER BY t.name, i.index_id`)
	if err != nil {
		return "", fmt.Errorf("list indexes: %w", err)
	}
	defer rows.Close()

	type dbIndex struct {
		schema string
		table  string
		name   string
	}
	var indexes []dbIndex
	for rows.Next() {
		var idx dbIndex
		if err := rows.Scan(&idx.schema, &idx.table, &idx.name); err != nil {
			return "", err
		}
		indexes = append(indexes, idx)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(indexes) == 0 {
		return "Index maintenance: no user index to reorganize", nil
	}

	for _, idx := range indexes {
		query := fmt.Sprintf(`ALTER INDEX [%s] ON [%s].[%s] REORGANIZE;`, idx.name, idx.schema, idx.table)
		if _, err := database.Exec(query); err != nil {
			return "", fmt.Errorf("REORGANIZE [%s].[%s].[%s]: %w", idx.schema, idx.table, idx.name, err)
		}
	}
	return fmt.Sprintf("Index maintenance: REORGANIZE %d user index(es) (online)", len(indexes)), nil
}

// sqliteFreelistCount returns the number of free pages (PRAGMA freelist_count),
// used to make the VACUUM observable in the task message.
func sqliteFreelistCount(database *sql.DB) (int, error) {
	var n int
	if err := database.QueryRow(`PRAGMA freelist_count;`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}
