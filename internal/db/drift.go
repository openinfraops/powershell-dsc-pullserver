package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// Default drift-detection tuning knobs, applied when neither the database
// (dsc_settings) nor config.json sets a value.
const (
	DefaultDriftTransitionThreshold = 2
	DefaultDriftPeriod              = 24 * time.Hour
	DefaultDriftAlertRepeat         = 6 * time.Hour
	DefaultDriftDetectionInterval   = 5 * time.Minute
	// DefaultDriftMaxResourcesPerReport is the safety cap on the number of
	// resources recorded for drift detection from a single report. A report that
	// carries more resource entries than this limit (a misbehaving or malicious
	// node, or a pathological configuration) is truncated so a single report
	// cannot create an unbounded number of drift_state / drift_events rows in
	// one transaction. Normal configurations are well below this bound.
	DefaultDriftMaxResourcesPerReport = 1000
)

// DriftConfig is the effective drift-detection configuration after applying the
// precedence: database (dsc_settings) > config.json (dsc_pullserver.*) >
// built-in defaults.
type DriftConfig struct {
	Enabled   bool
	Interval  time.Duration
	Threshold int
	Period    time.Duration
	Repeat    time.Duration
	// MaxResourcesPerReport is the cap on the number of resources recorded for
	// drift detection from a single report (0 when unset, resolved to the
	// built-in default by ResolveDriftConfig).
	MaxResourcesPerReport int
}

// ResolveDriftConfig computes the effective drift configuration. The database
// (dsc_settings) is authoritative: when a drift knob is explicitly set
// (non-NULL) there it wins. When it is not configured (NULL), the value falls
// back to config.json, then to the built-in defaults. Keeping the source in a
// shared database makes the setting consistent across application nodes.
func ResolveDriftConfig(settings DscSettings, cfg schema.HTTPConfig) DriftConfig {
	c := DriftConfig{
		Interval:  DefaultDriftDetectionInterval,
		Threshold: DefaultDriftTransitionThreshold,
		Period:    DefaultDriftPeriod,
		Repeat:    DefaultDriftAlertRepeat,
	}
	if settings.DriftEnabled != nil {
		c.Enabled = *settings.DriftEnabled
	} else {
		c.Enabled = cfg.EnableDriftDetection
	}
	if settings.DriftDetectionIntervalMins != nil {
		c.Interval = time.Duration(*settings.DriftDetectionIntervalMins) * time.Minute
	} else if cfg.DriftDetectionIntervalMins > 0 {
		c.Interval = time.Duration(cfg.DriftDetectionIntervalMins) * time.Minute
	}
	if settings.DriftTransitionThreshold != nil {
		c.Threshold = *settings.DriftTransitionThreshold
	} else if cfg.DriftTransitionThreshold > 0 {
		c.Threshold = cfg.DriftTransitionThreshold
	}
	if settings.DriftPeriodHours != nil {
		c.Period = time.Duration(*settings.DriftPeriodHours) * time.Hour
	} else if cfg.DriftPeriodHours > 0 {
		c.Period = time.Duration(cfg.DriftPeriodHours) * time.Hour
	}
	if settings.DriftAlertRepeatMinutes != nil {
		c.Repeat = time.Duration(*settings.DriftAlertRepeatMinutes) * time.Minute
	} else if cfg.DriftAlertRepeatMinutes > 0 {
		c.Repeat = time.Duration(cfg.DriftAlertRepeatMinutes) * time.Minute
	}
	// The per-report resource cap follows the same precedence: database
	// (dsc_settings) > config.json > built-in default. See the "Cap resources"
	// hardening item.
	if settings.DriftMaxResourcesPerReport != nil {
		c.MaxResourcesPerReport = *settings.DriftMaxResourcesPerReport
	} else if cfg.DriftMaxResourcesPerReport > 0 {
		c.MaxResourcesPerReport = cfg.DriftMaxResourcesPerReport
	} else {
		c.MaxResourcesPerReport = DefaultDriftMaxResourcesPerReport
	}
	return c
}

// DriftEvent is a detected configuration drift for a single resource under a
// specific, unchanged configuration (MOF checksum).
type DriftEvent struct {
	ID              int64     `json:"id"`
	AgentID         string    `json:"agent_id"`
	NodeName        string    `json:"node_name"`
	ConfigChecksum  string    `json:"config_checksum"`
	ConfigVersion   string    `json:"config_version"`
	ResourceID      string    `json:"resource_id"`
	ResourceName    string    `json:"resource_name"`
	InstanceName    string    `json:"instance_name"`
	ModuleName      string    `json:"module_name"`
	DriftType       string    `json:"drift_type"` // "regression" | "flip"
	TransitionCount int       `json:"transition_count"`
	Status          string    `json:"status"` // "open" | "resolved"
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	LastAlertedAt   time.Time `json:"last_alerted_at"`
}

// DriftInput carries the report-derived inputs for the in-transaction drift
// write. Threshold/Period default to the package defaults when zero.
type DriftInput struct {
	AgentID    string
	ReportID   int64
	StatusData []string
	Now        time.Time
	Threshold  int
	Period     time.Duration
	// MaxResources caps the number of resources recorded for drift detection
	// from this report (0 = no cap). It is a safety bound so a single report
	// cannot create an unbounded number of drift_state / drift_events rows.
	MaxResources int
}

// DriftDetectionParams are the tuning knobs for the periodic drift task.
type DriftDetectionParams struct {
	Now       time.Time
	Repeat    time.Duration
	Period    time.Duration
	Threshold int
}

// driftResource is one resource's observed state, extracted from a report's
// StatusData entry.
type driftResource struct {
	ResourceID   string
	ResourceName string
	InstanceName string
	ModuleName   string
	ConfigName   string
	InDesired    bool
	StateChanged bool
}

// EnsureDriftSchema creates the drift_state and drift_events tables for
// already-created databases. The base schema files create them with CREATE
// TABLE IF NOT EXISTS; this backfills existing deployments, each statement being
// idempotent (guarded by sysobjects for SQL Server / IF NOT EXISTS for SQLite).
func EnsureDriftSchema(database *sql.DB, driver string) error {
	for _, stmt := range driftSchemaStatements(driver) {
		if _, err := database.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// driftSchemaStatements returns the ordered, idempotent statements that create
// the drift tables, split per driver so the invariants can be unit-tested.
func driftSchemaStatements(driver string) []string {
	if driver == "mssql" || driver == "sqlserver" {
		return []string{
			`IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='drift_state' AND xtype='U')
CREATE TABLE drift_state (
    agent_id NVARCHAR(128) NOT NULL,
    config_checksum NVARCHAR(128) NOT NULL,
    resource_id NVARCHAR(255) NOT NULL,
    resource_name NVARCHAR(255),
    instance_name NVARCHAR(255),
    module_name NVARCHAR(255),
    config_version NVARCHAR(255),
    last_state INT NOT NULL DEFAULT -1,
    transition_count INT NOT NULL DEFAULT 0,
    first_seen DATETIME,
    last_seen DATETIME,
    last_flip DATETIME,
    PRIMARY KEY (agent_id, config_checksum, resource_id)
)`,
			`IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='drift_events' AND xtype='U')
CREATE TABLE drift_events (
    id INT IDENTITY(1,1) PRIMARY KEY,
    agent_id NVARCHAR(128) NOT NULL,
    config_checksum NVARCHAR(128) NOT NULL,
    config_version NVARCHAR(255),
    resource_id NVARCHAR(255) NOT NULL,
    resource_name NVARCHAR(255),
    instance_name NVARCHAR(255),
    module_name NVARCHAR(255),
    drift_type NVARCHAR(32),
    transition_count INT NOT NULL DEFAULT 0,
    status NVARCHAR(16) NOT NULL DEFAULT 'open',
    first_seen DATETIME,
    last_seen DATETIME,
    last_alerted_at DATETIME,
    CONSTRAINT ux_drift_events UNIQUE (agent_id, config_checksum, resource_id)
)`,
			`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name='idx_drift_events_status' AND object_id = OBJECT_ID('drift_events'))
CREATE INDEX idx_drift_events_status ON drift_events(status, last_seen)`,
		}
	}
	return []string{
		`CREATE TABLE IF NOT EXISTS drift_state (
    agent_id TEXT NOT NULL,
    config_checksum TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    resource_name TEXT,
    instance_name TEXT,
    module_name TEXT,
    config_version TEXT,
    last_state INTEGER NOT NULL DEFAULT -1,
    transition_count INTEGER NOT NULL DEFAULT 0,
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    last_flip TIMESTAMP,
    PRIMARY KEY (agent_id, config_checksum, resource_id)
)`,
		`CREATE TABLE IF NOT EXISTS drift_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    config_checksum TEXT NOT NULL,
    config_version TEXT,
    resource_id TEXT NOT NULL,
    resource_name TEXT,
    instance_name TEXT,
    module_name TEXT,
    drift_type TEXT,
    transition_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    last_alerted_at TIMESTAMP,
    UNIQUE (agent_id, config_checksum, resource_id)
)`,
		`CREATE INDEX IF NOT EXISTS idx_drift_events_status ON drift_events(status, last_seen)`,
	}
}

// ApplyDriftTx records the resources of a DSC report and derives configuration
// drift, in the same transaction as the report insert. It is a no-op when no
// StatusData entry carries a MOF checksum (the drift signal requires a stable
// configuration identity).
func ApplyDriftTx(tx *sql.Tx, in DriftInput) error {
	if in.Threshold <= 0 {
		in.Threshold = DefaultDriftTransitionThreshold
	}
	if in.Period <= 0 {
		in.Period = DefaultDriftPeriod
	}
	checksum, resources := extractDriftResources(in.StatusData)
	if checksum == "" || len(resources) == 0 {
		return nil
	}
	// Apply the per-report resource cap. A report that carries more resources
	// than the configured limit (a misbehaving or malicious node, or a
	// pathological configuration) is truncated so a single report cannot create
	// an unbounded number of drift rows in one transaction.
	if in.MaxResources > 0 && len(resources) > in.MaxResources {
		logs.WriteLogFile(fmt.Sprintf(
			"WARN [DRIFT] Report %d for agent %s carries %d resource(s); capping drift recording at %d (drift_max_resources_per_report). Increase the cap if this is a legitimate large configuration.",
			in.ReportID, in.AgentID, len(resources), in.MaxResources))
		resources = resources[:in.MaxResources]
	}
	now := formatDBTime(in.Now.UTC())
	for _, r := range resources {
		if err := applyDriftResource(tx, in, checksum, r, now); err != nil {
			return err
		}
	}
	return nil
}

// applyDriftResource updates the per-(agent, config, resource) state row and,
// when the resource is currently drifting under an unchanged configuration,
// opens (or refreshes) a drift event.
func applyDriftResource(tx *sql.Tx, in DriftInput, checksum string, r driftResource, now interface{}) error {
	key := r.ResourceID
	if key == "" {
		key = r.ResourceName
	}
	if key == "" {
		key = r.ModuleName + "|" + r.InstanceName
	}
	if key == "" {
		return nil
	}

	// deviated reports whether the resource drifted in this report. A resource
	// that is still not in the desired state obviously drifted; so does one whose
	// state had to change (StateChanged) to reach the desired state — it was out
	// of the desired state during this cycle even though it ends compliant. Only
	// resources that were in the desired state AND needed no change are non-drift.
	deviated := !r.InDesired || r.StateChanged
	curState := 0
	if !deviated {
		curState = 1
	}

	var lastState, trans int
	var firstSeenRaw, lastFlipRaw interface{}
	err := tx.QueryRow(`SELECT last_state, transition_count, first_seen, last_flip FROM drift_state WHERE agent_id=? AND config_checksum=? AND resource_id=?`,
		in.AgentID, checksum, key).Scan(&lastState, &trans, &firstSeenRaw, &lastFlipRaw)
	switch {
	case err == sql.ErrNoRows:
		_, err = tx.Exec(`INSERT INTO drift_state (agent_id, config_checksum, resource_id, resource_name, instance_name, module_name, config_version, last_state, transition_count, first_seen, last_seen, last_flip) VALUES (?,?,?,?,?,?,?,?,0,?,?,NULL)`,
			in.AgentID, checksum, key, r.ResourceName, r.InstanceName, r.ModuleName, r.ConfigName, curState, now, now)
		return err
	case err != nil:
		return err
	}

	changed := lastState != curState
	newTrans := trans
	lastFlip, lastFlipOK := parseDBTime(lastFlipRaw)
	if changed {
		newTrans = 1
		if lastFlipOK && in.Now.Sub(lastFlip) <= in.Period {
			newTrans = trans + 1
		} else if lastFlipOK {
			newTrans = 1
		}
	}
	// last_flip is only refreshed when the resource changed state. The new value
	// is computed in Go rather than with "CASE WHEN ? THEN ? ELSE last_flip END"
	// in the SET clause, because go-mssqldb does not accept a Go bool used as a
	// T-SQL predicate in that position (SQL error 4145) — the same root cause as
	// the error-groups fix. When nothing changed we keep the previously stored
	// value (which may be NULL), so the flip timestamp is preserved exactly.
	newLastFlip := lastFlipRaw
	if changed {
		newLastFlip = now
	}
	_, err = tx.Exec(`UPDATE drift_state SET last_state=?, transition_count=?, last_seen=?, last_flip=?, config_version=?, resource_name=?, instance_name=?, module_name=? WHERE agent_id=? AND config_checksum=? AND resource_id=?`,
		curState, newTrans, now, newLastFlip, r.ConfigName, r.ResourceName, r.InstanceName, r.ModuleName, in.AgentID, checksum, key)
	if err != nil {
		return err
	}

	// A resource that deviated from the desired state under the same
	// configuration is drift: either it was compliant after apply then deviated
	// (regression), or its state had to change to stay compliant (StateChanged =
	// auto-corrected drift) / it oscillates (>= threshold flips within the period,
	// a flip, preferred as it indicates instability). A resource that is simply
	// failing and was never observed compliant is an apply error, handled by the
	// error groups, not drift.
	if deviated {
		driftType := ""
		switch {
		case newTrans >= in.Threshold:
			driftType = "flip"
		case lastState == 1:
			driftType = "regression"
		}
		if driftType != "" {
			return upsertDriftEvent(tx, in, checksum, r, key, driftType, newTrans, now)
		}
		return nil
	}
	// The resource is back in the desired state without any change: resolve any
	// open drift.
	return resolveDriftEvent(tx, in.AgentID, checksum, key, now)
}

func upsertDriftEvent(tx *sql.Tx, in DriftInput, checksum string, r driftResource, key, driftType string, trans int, now interface{}) error {
	res, err := tx.Exec(`UPDATE drift_events SET drift_type=?, transition_count=?, status='open', last_seen=?, config_version=?, resource_name=?, instance_name=?, module_name=? WHERE agent_id=? AND config_checksum=? AND resource_id=?`,
		driftType, trans, now, r.ConfigName, r.ResourceName, r.InstanceName, r.ModuleName, in.AgentID, checksum, key)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err = tx.Exec(`INSERT INTO drift_events (agent_id, config_checksum, config_version, resource_id, resource_name, instance_name, module_name, drift_type, transition_count, status, first_seen, last_seen, last_alerted_at) VALUES (?,?,?,?,?,?,?,?,?,'open',?,?,NULL)`,
		in.AgentID, checksum, r.ConfigName, key, r.ResourceName, r.InstanceName, r.ModuleName, driftType, trans, now, now)
	return err
}

func resolveDriftEvent(tx *sql.Tx, agentID, checksum, key string, now interface{}) error {
	_, err := tx.Exec(`UPDATE drift_events SET status='resolved', last_seen=? WHERE agent_id=? AND config_checksum=? AND resource_id=? AND status='open'`,
		now, agentID, checksum, key)
	return err
}

// extractDriftResources returns the MOF checksum and the observed resources
// across a report's StatusData entries. The checksum is the first non-empty
// CurrentChecksum found.
func extractDriftResources(statusData []string) (string, []driftResource) {
	checksum := ""
	resources := []driftResource{}
	for _, entry := range statusData {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(entry), &m); err != nil {
			continue
		}
		if cs := mapString(m, "CurrentChecksum"); cs != "" && checksum == "" {
			checksum = cs
		}
		collect := func(arrName string, desired bool) {
			arr, ok := m[arrName].([]interface{})
			if !ok {
				return
			}
			for _, item := range arr {
				obj, ok := item.(map[string]interface{})
				if !ok {
					continue
				}
				desiredState := desired
				if v, ok := obj["InDesiredState"].(bool); ok {
					desiredState = v
				}
				stateChanged := schema.ParseBoolFlexible(obj["StateChanged"])
				resources = append(resources, driftResource{
					ResourceID:   mapString(obj, "ResourceId"),
					ResourceName: mapString(obj, "ResourceName"),
					InstanceName: mapString(obj, "InstanceName"),
					ModuleName:   mapString(obj, "ModuleName"),
					ConfigName:   mapString(obj, "ConfigurationName"),
					InDesired:    desiredState,
					StateChanged: stateChanged,
				})
			}
		}
		collect("ResourcesInDesiredState", true)
		collect("ResourcesNotInDesiredState", false)
	}
	return checksum, resources
}

func mapString(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return strings.TrimSpace(v)
	default:
		return ""
	}
}

// DriftEventFilter narrows a ListDriftEvents call.
type DriftEventFilter struct {
	Status  string
	AgentID string
	Offset  int
	Limit   int
}

// ListDriftEvents returns drift events (optionally filtered by status / node),
// ordered by most recent, joined with the agent's node name.
func ListDriftEvents(database *sql.DB, f DriftEventFilter) ([]DriftEvent, error) {
	q := `SELECT d.id, d.agent_id, COALESCE(a.node_name, ''), d.config_checksum, d.config_version, d.resource_id, d.resource_name, d.instance_name, d.module_name, d.drift_type, d.transition_count, d.status, d.first_seen, d.last_seen, d.last_alerted_at
	FROM drift_events d LEFT JOIN agents a ON a.agent_id = d.agent_id WHERE 1=1`
	args := []interface{}{}
	if f.Status != "" {
		q += " AND d.status = ?"
		args = append(args, f.Status)
	}
	if f.AgentID != "" {
		q += " AND d.agent_id = ?"
		args = append(args, f.AgentID)
	}
	q += " ORDER BY d.last_seen DESC, d.id DESC"
	if f.Limit > 0 {
		if isMSSQL() {
			q += " OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"
			args = append(args, f.Offset, f.Limit)
		} else {
			q += " LIMIT ? OFFSET ?"
			args = append(args, f.Limit, f.Offset)
		}
	}
	rows, err := database.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := []DriftEvent{}
	for rows.Next() {
		var e DriftEvent
		var firstSeen, lastSeen, lastAlerted interface{}
		if err := rows.Scan(&e.ID, &e.AgentID, &e.NodeName, &e.ConfigChecksum, &e.ConfigVersion, &e.ResourceID, &e.ResourceName, &e.InstanceName, &e.ModuleName, &e.DriftType, &e.TransitionCount, &e.Status, &firstSeen, &lastSeen, &lastAlerted); err != nil {
			return nil, err
		}
		e.FirstSeen, _ = parseDBTime(firstSeen)
		e.LastSeen, _ = parseDBTime(lastSeen)
		e.LastAlertedAt, _ = parseDBTime(lastAlerted)
		events = append(events, e)
	}
	return events, rows.Err()
}

// RunDriftDetection selects open drift events that have not been alerted within
// the repeat window, marks them as alerted, and returns them so the caller can
// emit the alert. It is the periodic task counterpart of ListDriftEvents.
func RunDriftDetection(database *sql.DB, p DriftDetectionParams) ([]DriftEvent, error) {
	if p.Repeat <= 0 {
		p.Repeat = DefaultDriftAlertRepeat
	}
	cutoff := formatDBTime(p.Now.UTC().Add(-p.Repeat))
	rows, err := database.Query(`SELECT id, agent_id, config_checksum, config_version, resource_id, resource_name, instance_name, module_name, drift_type, transition_count, status, first_seen, last_seen FROM drift_events WHERE status='open' AND (last_alerted_at IS NULL OR last_alerted_at < ?)`, cutoff)
	if err != nil {
		return nil, err
	}
	var events []DriftEvent
	var ids []int64
	for rows.Next() {
		var e DriftEvent
		var firstSeen, lastSeen interface{}
		if err := rows.Scan(&e.ID, &e.AgentID, &e.ConfigChecksum, &e.ConfigVersion, &e.ResourceID, &e.ResourceName, &e.InstanceName, &e.ModuleName, &e.DriftType, &e.TransitionCount, &e.Status, &firstSeen, &lastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		e.FirstSeen, _ = parseDBTime(firstSeen)
		e.LastSeen, _ = parseDBTime(lastSeen)
		events = append(events, e)
		ids = append(ids, e.ID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	for _, id := range ids {
		if _, err := database.Exec(`UPDATE drift_events SET last_alerted_at=? WHERE id=?`, formatDBTime(p.Now.UTC()), id); err != nil {
			return nil, err
		}
	}
	return events, nil
}

// PurgeOldDriftEvents deletes the drift_events that have been resolved for
// longer than the retention window. Only "resolved" events are deleted: an open
// event represents active drift and is kept (it is the ongoing signal the alerts
// are driven by). Returns the number of deleted events.
func PurgeOldDriftEvents(database *sql.DB, driver string, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, fmt.Errorf("retentionDays must be > 0")
	}

	driver = strings.ToLower(driver)
	var (
		result sql.Result
		err    error
	)

	switch driver {
	case "mssql", "sqlserver":
		result, err = database.Exec(`DELETE FROM drift_events WHERE status = 'resolved' AND last_seen < DATEADD(day, -?, `+NowExpr(driver)+`)`, retentionDays)
	default:
		modifier := fmt.Sprintf("-%d days", retentionDays)
		result, err = database.Exec(`DELETE FROM drift_events WHERE status = 'resolved' AND datetime(last_seen) < datetime('now', ?)`, modifier)
	}
	if err != nil {
		return 0, err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	return rows, nil
}
