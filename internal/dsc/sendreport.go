package dsc

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// sendReportFlow carries the request-derived state of a single report so the
// handler body can be decomposed into focused steps without threading a dozen
// parameters. Every step preserves the exact statements and ordering of the
// original handler (F23: pure extraction, no logic change). In particular the
// report row write, the heartbeat update, the node-state update and the
// reboot/error-groups steps all run inside the SAME transaction, so the mutable
// tx state (tx, txFailed, reportId) lives on the flow.
type sendReportFlow struct {
	w                  http.ResponseWriter
	r                  *http.Request
	db                 *sql.DB
	agentId            string
	reportBody         []byte
	report             schema.DscReport
	errorsJson         []byte
	statusDataJson     []byte
	additionalDataJson []byte
	mofApplied         int
	rebootRequested    bool
	requester          string
	now                time.Time
	thr                int
	win                int
	driftCfg           store.DriftConfig
	tx                 *sql.Tx
	txFailed           bool
	refused            bool // the report was refused on purpose, not lost
	reportId           int64
}

// readRequest reads the body, extracts the agent id, enforces the certificate
// binding and deserializes the report into its JSON/state fields. It writes a
// response and returns false when the request must be rejected.
func (f *sendReportFlow) readRequest() bool {
	reportBody, err := readBodyLimited(f.w, f.r, maxDSCRequestBody)
	if err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error reading body: %v", err))
		return false
	}
	rawId := f.r.PathValue("node")
	f.agentId = utils.ExtractAgentId(rawId)
	slog.Debug(fmt.Sprintf("[SENDREPORT] AgentId=%s (raw=%s), ReportSize=%d", f.agentId, rawId, len(reportBody)))

	// Identity binding: the presented client certificate must match the node
	// sending the report. No effect if client certificate validation
	// is disabled.
	if ok, cause := verifyNodeCertBinding(f.r, f.db, f.agentId); !ok {
		slog.Warn(fmt.Sprintf("[SENDREPORT] Certificate-to-node binding refused for agentId=%q: %s", f.agentId, cause))
		http.Error(f.w, "Forbidden", http.StatusForbidden)
		return false
	}

	// Deserialize the report
	var report schema.DscReport
	if err := json.Unmarshal(reportBody, &report); err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error parsing report JSON: %v", err))
		f.w.WriteHeader(http.StatusBadRequest)
		return false
	}
	f.report = report
	f.reportBody = reportBody

	// Prepare the JSON fields for the database
	f.errorsJson, _ = json.Marshal(report.Errors)
	f.statusDataJson, _ = json.Marshal(report.StatusData)
	f.additionalDataJson, _ = json.Marshal(report.AdditionalData)

	// Check for the presence of MetaData in StatusData
	f.mofApplied = 0
	for _, statusEntry := range report.StatusData {
		var entryMap map[string]interface{}
		if err := json.Unmarshal([]byte(statusEntry), &entryMap); err == nil {
			if _, ok := entryMap["MetaData"]; ok {
				f.mofApplied = 1
				break
			}
		}
	}

	// Reboot-derived state: the report is treated as unreliable, any
	// invalid/malformed value is considered "no reboot".
	f.rebootRequested = bool(report.RebootRequested)
	f.requester = extractRebootRequester(report.StatusData)
	return true
}

// initRuntime snapshots the per-report runtime knobs (reboot threshold/window)
// and the drift configuration. Drift detection uses the DB (dsc_settings) as the
// authoritative source, falling back to config.json then to the built-in
// defaults when a knob is not configured (NULL).
func (f *sendReportFlow) initRuntime() {
	f.now = time.Now().UTC()
	if config.Current != nil {
		f.thr = config.Current.DSCPullServer.RebootLoopThreshold
		f.win = config.Current.DSCPullServer.RebootLoopWindowMins
	}
	var driftCfg store.DriftConfig
	if settings, err := store.GetDscSettings(f.db); err == nil {
		cfg := config.HTTPConfig{}
		if config.Current != nil {
			cfg = config.Current.DSCPullServer
		}
		driftCfg = store.ResolveDriftConfig(settings, cfg)
	}
	f.driftCfg = driftCfg
}

// beginTx opens the single transaction used for the report write, the heartbeat
// update and the node-state/rollout update. It returns false when the
// transaction could not be started (the caller responds without persisting).
func (f *sendReportFlow) beginTx() bool {
	tx, err := f.db.Begin()
	if err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error starting transaction: %v", err))
		return false
	}
	f.tx = tx
	return true
}

// reportWriterMu queues the reports on SQLite, which has a single writer. SQLite
// itself does not queue: under a burst, some transactions keep missing the lock
// until busy_timeout expires.
var reportWriterMu sync.Mutex

// lockReportWriter waits for this report's turn and returns the release function.
// SQL Server handles concurrent writers itself.
func lockReportWriter() func() {
	if config.Current != nil && store.IsMSSQL(config.Current.Database.Driver) {
		return func() {}
	}
	reportWriterMu.Lock()
	return reportWriterMu.Unlock
}

// writeReportRow writes the report row (update of an owned job, refusal of a
// foreign job, or insert of a new job) inside the transaction. The DSC job_id
// ownership check (GHSA-j7jm-8j59-cf2x) is preserved.
func (f *sendReportFlow) writeReportRow() {
	report := f.report
	agentId := f.agentId

	// A DSC job_id belongs to a single node. A node may re-send (update) a
	// report it already owns, but must never overwrite or claim another
	// node's report by reusing its job_id: the update is scoped to
	// (job_id, agent_id), and a job_id owned by another node is refused rather
	// than reattributed to the caller.
	var owned, foreign int
	if err := f.tx.QueryRow(`SELECT COUNT(*) FROM reports WHERE job_id = ? AND agent_id = ?`, report.JobId, agentId).Scan(&owned); err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error SELECT COUNT (owned) on reports: %v", err))
		f.txFailed = true
		return
	}
	if err := f.tx.QueryRow(`SELECT COUNT(*) FROM reports WHERE job_id = ? AND agent_id <> ?`, report.JobId, agentId).Scan(&foreign); err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error SELECT COUNT (foreign) on reports: %v", err))
		f.txFailed = true
		return
	}
	switch {
	case owned > 0:
		slog.Info(fmt.Sprintf("[SENDREPORT] Updating report in database: agent_id=%s, job_id=%s, operation_type=%s", agentId, report.JobId, report.OperationType))
		_, err := f.tx.Exec(`UPDATE reports SET 
			agent_id=?, report_format_version=?, operation_type=?, refresh_mode=?, status=?, start_time=?, end_time=?, reboot_requested=?, errors=?, status_data=?, additional_data=?, mof_applied=?, raw_json=?
			WHERE job_id=? AND agent_id=?`,
			agentId,
			report.ReportFormatVersion,
			report.OperationType,
			report.RefreshMode,
			report.Status,
			report.StartTime,
			report.EndTime,
			rebootRequestedString(report.RebootRequested),
			string(f.errorsJson),
			string(f.statusDataJson),
			string(f.additionalDataJson),
			f.mofApplied,
			string(f.reportBody),
			report.JobId,
			agentId,
		)
		if err != nil {
			slog.Error(fmt.Sprintf("[SENDREPORT] Error updating report in database: %v", err))
			f.txFailed = true
		}
		if !f.txFailed {
			// OPT3/F20: a DB error reading the report id is not ignored; it
			// marks the tx as failed so the whole report is rolled back.
			if _, err := store.QueryOptional(f.tx.QueryRow(`SELECT id FROM reports WHERE job_id = ? AND agent_id = ?`, report.JobId, agentId), &f.reportId); err != nil {
				slog.Error(fmt.Sprintf("[SENDREPORT] Error reading report id for job_id=%q agent_id=%q: %v", report.JobId, agentId, err))
				f.txFailed = true
			}
		}
	case foreign > 0:
		slog.Warn(fmt.Sprintf("[SENDREPORT] Refusing job_id=%q for agent_id=%q: already owned by another node", report.JobId, agentId))
		f.refused = true
		f.txFailed = true
	default:
		slog.Info(fmt.Sprintf("[SENDREPORT] Inserting report in database: agent_id=%s, job_id=%s, operation_type=%s", agentId, report.JobId, report.OperationType))
		id, err := store.InsertReturningIDTx(f.tx, `INSERT INTO reports (
			agent_id, job_id, report_format_version, operation_type, refresh_mode, status, start_time, end_time, reboot_requested, errors, status_data, additional_data, mof_applied, raw_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			agentId,
			report.JobId,
			report.ReportFormatVersion,
			report.OperationType,
			report.RefreshMode,
			report.Status,
			report.StartTime,
			report.EndTime,
			rebootRequestedString(report.RebootRequested),
			string(f.errorsJson),
			string(f.statusDataJson),
			string(f.additionalDataJson),
			f.mofApplied,
			string(f.reportBody),
			store.NowValue(config.Current.Database.Driver),
		)
		if err != nil {
			slog.Error(fmt.Sprintf("[SENDREPORT] Error inserting report in database: %v", err))
			f.txFailed = true
		} else {
			f.reportId = id
		}
	}
}

// touchAgentHeartbeat always updates the agent heartbeat inside the transaction.
// The frontend assumes a storage in UTC (parseUtc adds 'Z'), so the timestamp is
// bound via NowValue (driver-aware format) rather than a DB-local
// CURRENT_TIMESTAMP.
func (f *sendReportFlow) touchAgentHeartbeat() {
	_, err := f.tx.Exec("UPDATE agents SET last_communication = ? WHERE agent_id = ?", store.NowValue(config.Current.Database.Driver), f.agentId)
	if err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error updating last_communication: %v", err))
		f.txFailed = true
	}
}

// applyNodeState updates the agent's derived state (has_error_last_report/state)
// from the report and, when a MOF was applied, records the applied config for
// progressive rollout.
func (f *sendReportFlow) applyNodeState() {
	if f.mofApplied == 1 {
		hasError := 1
		state := "Failure"
		reportedOK := false
		if strings.ToLower(strings.TrimSpace(f.report.Status)) == "success" {
			hasError = 0
			state = "Success"
			reportedOK = true
		}
		_, err := f.tx.Exec("UPDATE agents SET has_error_last_report = ?, state = CASE WHEN LOWER(COALESCE(state, '')) = 'pending_reregistration' THEN state ELSE ? END WHERE agent_id = ?", hasError, state, f.agentId)
		if err != nil {
			slog.Error(fmt.Sprintf("[SENDREPORT] Error updating has_error_last_report/state: %v", err))
			f.txFailed = true
		}
		// Record the applied configuration and derive config_apply_state from the
		// reported checksum versus the current target, ALWAYS (whether or not the
		// rollout master switch is on): a node held back by a closed gate keeps
		// reporting with its OLD MOF, and a Success for that old MOF must not be
		// mistaken for the node having applied the new target (the rc3 fix). Only
		// the rollout/gate side effects remain conditional on the switch.
		if !f.txFailed {
			if checksum := store.ReportChecksum(f.report.StatusData); checksum != "" {
				if err := store.SetAgentAppliedConfigTx(f.tx, config.Current.Database.Driver, f.agentId, store.AgentConfigNameTx(f.tx, f.agentId), checksum, reportedOK); err != nil {
					slog.Error(fmt.Sprintf("[SENDREPORT] Error recording applied config for rollout: %v", err))
					f.txFailed = true
				}
			}
		}
	} else {
		slog.Warn(fmt.Sprintf("[SENDREPORT] Report ignored for web state (mof_applied=0): agent_id=%s, job_id=%s, operation_type=%s", f.agentId, f.report.JobId, f.report.OperationType))
	}
}

// finalizeTx commits the transaction after applying the reboot state and the
// error groups, or rolls it back when any step failed. It returns false when the
// report could not be stored.
func (f *sendReportFlow) finalizeTx() bool {
	if f.txFailed {
		_ = f.tx.Rollback()
		slog.Warn(fmt.Sprintf("[SENDREPORT] Transaction rolled back (report not persisted): agent_id=%s, job_id=%s", f.agentId, f.report.JobId))
		return f.refused
	}
	// Update of the derived reboot state, in the same transaction.
	if err := store.ApplyRebootReportState(f.tx, f.agentId, f.rebootRequested, f.requester, f.now, f.thr, f.win); err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error applying reboot report state: %v", err))
		_ = f.tx.Rollback()
		return false
	} else if err := applyErrorGroups(f.tx, f.agentId, f.report, f.now, f.reportId, f.driftCfg); err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error applying error groups: %v", err))
		_ = f.tx.Rollback()
		return false
	} else if err := f.tx.Commit(); err != nil {
		slog.Error(fmt.Sprintf("[SENDREPORT] Error committing transaction: %v", err))
		return false
	}
	return true
}

// store writes the report and the state it implies in one transaction. It returns
// false when the report could not be stored.
func (f *sendReportFlow) store() bool {
	defer lockReportWriter()()
	if !f.beginTx() {
		return false
	}
	f.writeReportRow()
	f.touchAgentHeartbeat()
	f.applyNodeState()
	return f.finalizeTx()
}

// respondNotStored tells the node that its report was not recorded, so that the
// loss is visible on the node and in the HTTP metrics.
func (f *sendReportFlow) respondNotStored() {
	http.Error(f.w, "Report not stored", http.StatusInternalServerError)
}

// respond signals a certificate rotation if applicable and writes the DSC
// SendReport response.
func (f *sendReportFlow) respond() {
	// Signals to the node, if applicable, that its certificate is in the renewal
	// window (DSC-certificateRotation header, Â§2.2.2.8).
	maybeSetCertificateRotationHeader(f.w, f.db, f.agentId)

	f.w.Header().Set("ProtocolVersion", "2.0")
	f.w.Header().Set("Content-Type", "application/json")
	f.w.WriteHeader(http.StatusOK)
	f.w.Write([]byte("{}"))
}

// SendReportHandler handles POST /PSDSCPullServer.svc/Nodes(AgentId='...')/SendReport
func SendReportHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f := &sendReportFlow{w: w, r: r, db: dbConn}
		if !f.readRequest() {
			return
		}
		if f.db == nil {
			f.respond()
			return
		}
		// Insert into the database, in a single transaction with the update of the
		// node's derived state (reboot). If a step fails, everything is rolled back so
		// as not to leave an inconsistent partial state between reports.reboot_requested and
		// agents.reboot_*.
		f.initRuntime()
		if !f.store() {
			f.respondNotStored()
			return
		}
		f.respond()
	}
}

// applyErrorGroups groups, in the current transaction, the report errors
// (report level + failed resources) into derived groups. The categorization
// rules and the daily fingerprint limit come from the configuration.
func applyErrorGroups(tx *sql.Tx, agentId string, report schema.DscReport, now time.Time, reportId int64, driftCfg store.DriftConfig) error {
	var rules []schema.CategoryRule
	dailyLimit := 0
	if config.Current != nil {
		rules = config.Current.DSCPullServer.ErrorCategories
		dailyLimit = config.Current.DSCPullServer.ErrorFingerprintDailyLimit
	}
	if err := store.ApplyErrorGroupsTx(tx, store.ErrorGroupWriteInput{
		AgentID:    agentId,
		ReportID:   reportId,
		Errors:     report.Errors,
		StatusData: report.StatusData,
		Now:        now,
		Rules:      rules,
		DailyLimit: dailyLimit,
	}); err != nil {
		return err
	}
	// Drift detection shares the same report transaction. It is gated on the
	// resolved drift configuration so the drift tables are only consulted when
	// the feature is enabled; it only runs when the report carries a MOF checksum
	// (a stable configuration identity).
	if driftCfg.Enabled {
		return store.ApplyDriftTx(tx, store.DriftInput{
			AgentID:      agentId,
			ReportID:     reportId,
			StatusData:   report.StatusData,
			Now:          now,
			Threshold:    driftCfg.Threshold,
			Period:       driftCfg.Period,
			MaxResources: driftCfg.MaxResourcesPerReport,
		})
	}
	return nil
}

// rebootRequestedString normalizes the reports.reboot_requested column (TEXT):
// we write "1"/"0" for new reports, which ParseBoolFlexible reads
// interchangeably in addition to the older "True"/"False" values.
func rebootRequestedString(v schema.FlexBool) string {
	if bool(v) {
		return "1"
	}
	return "0"
}

// extractRebootRequester scans the StatusData entries and returns
// the identifier of the resource that requested a reboot, in the format
// "<ModuleName|SourceInfo>:<ResourceId>". In the absence of a reliable identifier,
// it falls back to the only available field, then to "(unknown)". Returns ""
// if no entry requests a reboot.
func extractRebootRequester(statusData []string) string {
	for _, entry := range statusData {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(entry), &m); err != nil {
			continue
		}
		if !rebootFlagFromMap(m) {
			continue
		}
		module := mapString(m, "ModuleName")
		source := mapString(m, "SourceInfo")
		resource := mapString(m, "ResourceId")
		if module == "" {
			module = source
		}
		switch {
		case module != "" && resource != "":
			return module + ":" + resource
		case module != "":
			return module
		case resource != "":
			return resource
		default:
			return "(unknown)"
		}
	}
	return ""
}

// rebootFlagFromMap reads the RebootRequested flag (case-insensitive) of a
// StatusData entry, in the same tolerant way as ParseBoolFlexible.
func rebootFlagFromMap(m map[string]interface{}) bool {
	for k, v := range m {
		if strings.EqualFold(k, "RebootRequested") {
			return schema.ParseBoolFlexible(v)
		}
	}
	return false
}

// mapString returns the string value of a JSON map key, or "" if absent
// or not a string.
func mapString(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
