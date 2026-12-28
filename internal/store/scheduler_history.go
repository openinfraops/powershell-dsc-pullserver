package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

type SchedulerTaskInfo struct {
	TaskName    string  `json:"task_name"`
	DisplayName string  `json:"display_name"`
	NextRunAt   *string `json:"next_run_at,omitempty"`
	LastRunAt   *string `json:"last_run_at,omitempty"`
	LastStatus  string  `json:"last_status"`
	LastMessage string  `json:"last_message,omitempty"`
	// Enabled reports whether the task is enabled per the current server
	// configuration. It is populated by the API handler (which has access to
	// the config) so the Scheduler page can display the enabled state without
	// exposing the (secret-bearing) scheduler configuration to non-admin users.
	Enabled bool `json:"enabled"`
	// Running reports whether a run is in progress on this server. Populated by the API
	// handler too.
	Running bool `json:"running"`
	// CanStop reports whether the run in progress can be stopped now, and Stopping whether
	// somebody already did. Populated by the API handler too.
	CanStop  bool `json:"can_stop"`
	Stopping bool `json:"stopping"`
}

type SchedulerTaskRun struct {
	TaskName      string  `json:"task_name"`
	StartedAt     string  `json:"started_at"`
	FinishedAt    *string `json:"finished_at,omitempty"`
	Status        string  `json:"status"`
	Message       string  `json:"message,omitempty"`
	TriggerSource string  `json:"trigger_source"`
}

func formatTS(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05")
}

// tsValue returns a value to bind into a timestamp column for the given driver.
// SQLite stores timestamps as the text "2006-01-02 15:04:05"; MSSQL DATETIME
// columns must receive a time.Time, bound natively by go-mssqldb. Binding a
// formatted string makes SQL Server implicitly convert nvarchar->datetime using
// the session DATEFORMAT, which fails with error 242 ("out of range") under a
// dmy/mdy language (a leading 4-digit token is misread as the day/month).
func tsValue(driver string, t time.Time) interface{} {
	if IsMSSQL(driver) {
		return t.UTC()
	}
	return formatTS(t)
}

// tsValuePtr behaves like tsValue for a nullable pointer (nil -> SQL NULL).
func tsValuePtr(driver string, t *time.Time) interface{} {
	if t == nil {
		return nil
	}
	return tsValue(driver, *t)
}

func anyToString(v interface{}) (string, bool) {
	if v == nil {
		return "", false
	}
	switch t := v.(type) {
	case time.Time:
		return formatTS(t), true
	case []byte:
		s := strings.TrimSpace(string(t))
		if s == "" {
			return "", false
		}
		return s, true
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return "", false
		}
		return s, true
	default:
		s := strings.TrimSpace(fmt.Sprintf("%v", t))
		if s == "" || s == "<nil>" {
			return "", false
		}
		return s, true
	}
}

func UpsertSchedulerTask(db *sql.DB, driver, taskName, displayName string, nextRunAt *time.Time) error {
	nextAny := tsValuePtr(driver, nextRunAt)
	now := NowValue(driver)
	if IsMSSQL(driver) {
		_, err := db.Exec(`
IF EXISTS (SELECT 1 FROM scheduler_tasks WHERE task_name = ?)
BEGIN
	UPDATE scheduler_tasks SET display_name = ?, next_run_at = ?, updated_at = ? WHERE task_name = ?
END
ELSE
BEGIN
	INSERT INTO scheduler_tasks (task_name, display_name, next_run_at, last_status, updated_at) VALUES (?, ?, ?, 'idle', ?)
END`, taskName, displayName, nextAny, now, taskName, taskName, displayName, nextAny, now)
		return err
	}
	_, err := db.Exec(`
INSERT INTO scheduler_tasks (task_name, display_name, next_run_at, last_status, updated_at)
VALUES (?, ?, ?, 'idle', ?)
ON CONFLICT(task_name) DO UPDATE SET
	display_name=excluded.display_name,
	next_run_at=excluded.next_run_at,
	updated_at=?`, taskName, displayName, nextAny, now, now)
	return err
}

// triggerManual is the source of the runs asked for by an administrator.
const triggerManual = "manual"

// BeginSchedulerTaskRun records the start of a run and the date of the next one.
func BeginSchedulerTaskRun(db *sql.DB, driver, taskName, displayName, triggerSource string, startedAt time.Time, nextRunAt *time.Time) error {
	if err := UpsertSchedulerTask(db, driver, taskName, displayName, nextRunAt); err != nil {
		return err
	}
	return insertRunningTask(db, driver, taskName, triggerSource, startedAt)
}

// BeginManualTaskRun records the start of a run asked for by an administrator. It does
// not move the automatic schedule, so the date of the next run stays as it is.
func BeginManualTaskRun(db *sql.DB, driver, taskName, displayName string, startedAt time.Time) error {
	if _, err := db.Exec(`INSERT INTO scheduler_tasks (task_name, display_name, last_status, updated_at)
		SELECT ?, ?, 'idle', ? WHERE NOT EXISTS (SELECT 1 FROM scheduler_tasks WHERE task_name = ?)`,
		taskName, displayName, NowValue(driver), taskName); err != nil {
		return err
	}
	return insertRunningTask(db, driver, taskName, triggerManual, startedAt)
}

func insertRunningTask(db *sql.DB, driver, taskName, triggerSource string, startedAt time.Time) error {
	started, now := tsValue(driver, startedAt), NowValue(driver)
	if _, err := db.Exec(`UPDATE scheduler_tasks SET last_run_at = ?, last_status = 'running', last_message = NULL, updated_at = ? WHERE task_name = ?`, started, now, taskName); err != nil {
		return err
	}
	_, err := db.Exec(`INSERT INTO scheduler_task_runs (task_name, started_at, status, trigger_source, created_at) VALUES (?, ?, 'running', ?, ?)`, taskName, started, triggerSource, now)
	return err
}

// CompleteSchedulerTaskRun records the end of an automatic run.
func CompleteSchedulerTaskRun(db *sql.DB, driver, taskName, status, message string, finishedAt time.Time, nextRunAt *time.Time) error {
	if err := finishTaskRun(db, driver, taskName, false, status, message, finishedAt); err != nil {
		return err
	}
	_, err := db.Exec(`UPDATE scheduler_tasks SET next_run_at = ? WHERE task_name = ?`, tsValuePtr(driver, nextRunAt), taskName)
	return err
}

// CompleteManualTaskRun records the end of a run started by BeginManualTaskRun.
func CompleteManualTaskRun(db *sql.DB, driver, taskName, status, message string, finishedAt time.Time) error {
	return finishTaskRun(db, driver, taskName, true, status, message, finishedAt)
}

// maxTaskMessage is the size of the message columns on SQL Server, NVARCHAR(512), in
// UTF-16 units. A longer message would make the update fail, and the run would stay
// "running". The whole error is in the log.
const maxTaskMessage = 512

func shortTaskMessage(message string) string {
	units := utf16.Encode([]rune(message))
	if len(units) <= maxTaskMessage {
		return message
	}
	units = units[:maxTaskMessage-3]
	if utf16.IsSurrogate(rune(units[len(units)-1])) && units[len(units)-1] < 0xDC00 {
		units = units[:len(units)-1] // do not cut a character in two
	}
	return string(utf16.Decode(units)) + "..."
}

// finishTaskRun closes the latest open run, manual or not: an automatic run and a
// manual one can overlap, and each must close its own line of the history.
func finishTaskRun(db *sql.DB, driver, taskName string, manual bool, status, message string, finishedAt time.Time) error {
	finished := tsValue(driver, finishedAt)
	message = shortTaskMessage(message)
	source := `trigger_source <> ?`
	if manual {
		source = `trigger_source = ?`
	}
	latest := `SELECT id FROM scheduler_task_runs WHERE task_name = ? AND ` + source + ` AND status = 'running' ORDER BY started_at DESC, id DESC LIMIT 1`
	if IsMSSQL(driver) {
		latest = `SELECT TOP (1) id FROM scheduler_task_runs WHERE task_name = ? AND ` + source + ` AND status = 'running' ORDER BY started_at DESC, id DESC`
	}
	if _, err := db.Exec(`UPDATE scheduler_task_runs SET finished_at = ?, status = ?, message = ? WHERE id IN (SELECT id FROM (`+latest+`) t)`,
		finished, status, message, taskName, triggerManual); err != nil {
		return err
	}
	_, err := db.Exec(`UPDATE scheduler_tasks SET last_status = ?, last_message = ?, updated_at = ? WHERE task_name = ?`, status, message, NowValue(driver), taskName)
	return err
}

func ListSchedulerTasks(db *sql.DB) ([]SchedulerTaskInfo, error) {
	rows, err := db.Query(`SELECT task_name, display_name, next_run_at, last_run_at, last_status, last_message FROM scheduler_tasks ORDER BY display_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SchedulerTaskInfo, 0)
	for rows.Next() {
		var t SchedulerTaskInfo
		var nextAny, lastAny, msgAny interface{}
		if err := rows.Scan(&t.TaskName, &t.DisplayName, &nextAny, &lastAny, &t.LastStatus, &msgAny); err != nil {
			return nil, err
		}
		if s, ok := anyToString(nextAny); ok {
			t.NextRunAt = &s
		}
		if s, ok := anyToString(lastAny); ok {
			t.LastRunAt = &s
		}
		if s, ok := anyToString(msgAny); ok {
			t.LastMessage = s
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func ListSchedulerTaskRuns(db *sql.DB, taskName string, limit int) ([]SchedulerTaskRun, error) {
	if limit <= 0 {
		limit = 50
	}
	query := fmt.Sprintf(`SELECT task_name, started_at, finished_at, status, message, trigger_source FROM scheduler_task_runs WHERE task_name = ? ORDER BY started_at DESC LIMIT %d`, limit)
	rows, err := db.Query(query, taskName)
	if err != nil {
		// MSSQL fallback (no LIMIT)
		queryMSSQL := fmt.Sprintf(`SELECT TOP (%d) task_name, started_at, finished_at, status, message, trigger_source FROM scheduler_task_runs WHERE task_name = ? ORDER BY started_at DESC`, limit)
		rows, err = db.Query(queryMSSQL, taskName)
		if err != nil {
			return nil, err
		}
	}
	defer rows.Close()
	out := make([]SchedulerTaskRun, 0)
	for rows.Next() {
		var r SchedulerTaskRun
		var startedAny, finishedAny, msgAny interface{}
		if err := rows.Scan(&r.TaskName, &startedAny, &finishedAny, &r.Status, &msgAny, &r.TriggerSource); err != nil {
			return nil, err
		}
		if s, ok := anyToString(startedAny); ok {
			r.StartedAt = s
		}
		if s, ok := anyToString(finishedAny); ok {
			r.FinishedAt = &s
		}
		if s, ok := anyToString(msgAny); ok {
			r.Message = s
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListSchedulerTaskRunsPage returns a paginated list of task runs ordered by newest first.
func ListSchedulerTaskRunsPage(db *sql.DB, driver, taskName string, offset, limit int) ([]SchedulerTaskRun, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	driver = strings.ToLower(driver)
	var (
		rows *sql.Rows
		err  error
	)

	if IsMSSQL(driver) {
		rows, err = db.Query(`
SELECT task_name, started_at, finished_at, status, message, trigger_source
FROM scheduler_task_runs
WHERE task_name = ?
ORDER BY started_at DESC
OFFSET ? ROWS FETCH NEXT ? ROWS ONLY`, taskName, offset, limit)
	} else {
		rows, err = db.Query(`
SELECT task_name, started_at, finished_at, status, message, trigger_source
FROM scheduler_task_runs
WHERE task_name = ?
ORDER BY started_at DESC
LIMIT ? OFFSET ?`, taskName, limit, offset)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]SchedulerTaskRun, 0)
	for rows.Next() {
		var r SchedulerTaskRun
		var startedAny, finishedAny, msgAny interface{}
		if err := rows.Scan(&r.TaskName, &startedAny, &finishedAny, &r.Status, &msgAny, &r.TriggerSource); err != nil {
			return nil, err
		}
		if s, ok := anyToString(startedAny); ok {
			r.StartedAt = s
		}
		if s, ok := anyToString(finishedAny); ok {
			r.FinishedAt = &s
		}
		if s, ok := anyToString(msgAny); ok {
			r.Message = s
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CancelRunningSchedulerTasks marks stale running scheduler executions as cancelled.
// This is used on app startup to close runs left in running state after an unclean stop.
func CancelRunningSchedulerTasks(db *sql.DB, driver string, cancelledAt time.Time, message string) (int64, error) {
	if strings.TrimSpace(message) == "" {
		message = "Cancelled on application startup"
	}

	finished := formatTS(cancelledAt)
	finishedMSSQL := cancelledAt.UTC()
	now := NowValue(driver)
	driver = strings.ToLower(driver)

	var result sql.Result
	var err error
	if IsMSSQL(driver) {
		result, err = db.Exec(`
UPDATE scheduler_task_runs
SET finished_at = ?, status = 'cancelled', message = CASE WHEN message IS NULL OR LTRIM(RTRIM(message)) = '' THEN ? ELSE message END
WHERE status = 'running'
`, finishedMSSQL, message)
	} else {
		result, err = db.Exec(`
UPDATE scheduler_task_runs
SET finished_at = ?, status = 'cancelled', message = CASE WHEN message IS NULL OR TRIM(message) = '' THEN ? ELSE message END
WHERE status = 'running'
`, finished, message)
	}
	if err != nil {
		return 0, err
	}

	cancelledCount, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}

	if cancelledCount > 0 {
		if IsMSSQL(driver) {
			_, err = db.Exec(`
UPDATE scheduler_tasks
SET last_status = 'cancelled', last_message = ?, updated_at = ?
WHERE last_status = 'running'
`, message, now)
		} else {
			_, err = db.Exec(`
UPDATE scheduler_tasks
SET last_status = 'cancelled', last_message = ?, updated_at = ?
WHERE last_status = 'running'
`, message, now)
		}
		if err != nil {
			return cancelledCount, err
		}
	}

	return cancelledCount, nil
}
