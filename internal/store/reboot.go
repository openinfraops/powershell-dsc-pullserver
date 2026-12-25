package store

import (
	"database/sql"
	"time"
)

// Default reboot-loop detection thresholds, used when the corresponding
// configuration keys (dsc_pullserver.reboot_loop_threshold /
// reboot_loop_window_mins) are left at their zero value.
const (
	DefaultRebootLoopThreshold  = 3
	DefaultRebootLoopWindowMins = 60
)

// ApplyRebootReportState updates the derived reboot state of an agent, in the
// same transaction as the report insert/update, so the report and the node
// record stay consistent.
//
// Semantics (from issue #94):
//   - rebootRequested=true: marks the node pending, records the latest
//     requester, and increments the consecutive request counter. On the first
//     report of a new streak (node was not pending) the counter is reset to 1
//     and reboot_pending_since is frozen at `now`.
//   - rebootRequested=false: clears the pending state, resets the counter, the
//     requester and the loop flag.
//   - reboot_loop is recomputed on every report: it is true when the counter
//     reaches `loopThreshold` (N) consecutive reports AND the streak has lasted
//     at least `loopWindowMins` (M) minutes.
//
// When the agent row does not exist the function is a no-op: the caller is
// expected to have ensured the node registration (upsert) before ingesting a
// report, and an orphan report should not create a phantom reboot state.
func ApplyRebootReportState(tx *sql.Tx, agentId string, rebootRequested bool, requester string, now time.Time, loopThreshold int, loopWindowMins int) error {
	if loopThreshold <= 0 {
		loopThreshold = DefaultRebootLoopThreshold
	}
	if loopWindowMins <= 0 {
		loopWindowMins = DefaultRebootLoopWindowMins
	}

	var pending bool
	var pendingSince interface{}
	var count int
	err := tx.QueryRow(`SELECT reboot_pending, reboot_pending_since, reboot_request_count FROM agents WHERE agent_id = ?`, agentId).
		Scan(&pending, &pendingSince, &count)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}

	// Report without a restart request: clear the derived state.
	if !rebootRequested {
		_, err = tx.Exec(`UPDATE agents SET reboot_pending = 0, reboot_pending_since = NULL, reboot_requested_by = NULL, reboot_loop = 0, reboot_request_count = 0 WHERE agent_id = ?`, agentId)
		return err
	}

	// Report with a restart request.
	if !pending || count < 1 {
		// New streak: start over at 1 and freeze the starting timestamp.
		count = 1
		pendingSince = now
	} else {
		count++
	}

	// Loop: N consecutive reports over a window of at least M minutes.
	loop := false
	if count >= loopThreshold {
		if t, ok := parseDBTime(pendingSince); ok {
			loop = now.Sub(t) >= time.Duration(loopWindowMins)*time.Minute
		}
	}

	_, err = tx.Exec(`UPDATE agents SET reboot_pending = 1, reboot_pending_since = ?, reboot_requested_by = ?, reboot_loop = ?, reboot_request_count = ? WHERE agent_id = ?`,
		formatDBTime(pendingSince), nullIfEmpty(requester), boolInt(loop), count, agentId)
	return err
}

// boolInt converts a boolean into an integer suitable for a BIT/INTEGER column.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// nullIfEmpty returns nil for an empty string so a NULL is stored instead of an
// empty value (used for reboot_requested_by).
func nullIfEmpty(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// formatDBTime normalises a value read from / intended for a timestamp column
// into the form each driver binds correctly. It is the counterpart of
// parseDBTime.
//
//   - SQLite stores timestamps as the text "2006-01-02 15:04:05" and its driver
//     binds a string directly, so the value is returned in that text form.
//   - MSSQL DATETIME columns must receive a time.Time (bound natively by
//     go-mssqldb): a "2006-01-02 15:04:05" string is implicitly converted
//     nvarchar->datetime using the session DATEFORMAT, which silently swaps the
//     day and month when both are &lt;= 12 (e.g. "2026-12-01" becomes Jan 12)
//     and fails with error 242 ("out of range") when the day-of-month is &gt; 12
//     (e.g. Dec 20) — so the running application could not persist error groups,
//     drift events, security notifications or reboot state on SQL Server.
func formatDBTime(v interface{}) interface{} {
	if v == nil {
		return nil
	}
	if isMSSQL() {
		return mssqlDatetimeParam(v)
	}
	switch t := v.(type) {
	case time.Time:
		return t.UTC().Format("2006-01-02 15:04:05")
	case string:
		if ts, ok := parseDBTimeString(t); ok {
			return ts.UTC().Format("2006-01-02 15:04:05")
		}
		return t
	case []byte:
		return string(t)
	default:
		return v
	}
}

// mssqlDatetimeParam converts a value go-mssqldb may hand back (a time.Time, a
// "2006-01-02 15:04:05" string, or its []byte) into a time.Time suitable for
// binding into a SQL Server DATETIME parameter, so no session-DATEFORMAT
// dependent string conversion takes place.
func mssqlDatetimeParam(v interface{}) interface{} {
	switch t := v.(type) {
	case time.Time:
		return t.UTC()
	case string:
		if ts, ok := parseDBTimeString(t); ok {
			return ts.UTC()
		}
		return v
	case []byte:
		if ts, ok := parseDBTimeString(string(t)); ok {
			return ts.UTC()
		}
		return v
	default:
		return v
	}
}
