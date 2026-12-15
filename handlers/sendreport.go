package handlers

import (
	"database/sql"
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"log"
	"net/http"
	"strings"
	"time"
)

// SendReportHandler handles POST /PSDSCPullServer.svc/Nodes(AgentId='...')/SendReport
func SendReportHandler(w http.ResponseWriter, r *http.Request) {
	reportBody, err := readBodyLimited(w, r, maxDSCRequestBody)
	if err != nil {
		log.Printf("[SENDREPORT] Error reading body: %v", err)
		return
	}
	rawId := r.PathValue("node")
	agentId := utils.ExtractAgentId(rawId)
	log.Printf("[SENDREPORT] AgentId=%s (raw=%s), ReportSize=%d", agentId, rawId, len(reportBody))

	// Identity binding: the presented client certificate must match the node
	// sending the report. No effect if client certificate validation
	// is disabled.
	if ok, cause := verifyNodeCertBinding(r, db.Shared(), agentId); !ok {
		log.Printf("[SENDREPORT] Certificate-to-node binding refused for agentId=%q: %s", agentId, cause)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	// Deserialize the report
	var report schema.DscReport
	if err := json.Unmarshal(reportBody, &report); err != nil {
		log.Printf("[SENDREPORT] Error parsing report JSON: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// Prepare the JSON fields for the database
	errorsJson, _ := json.Marshal(report.Errors)
	statusDataJson, _ := json.Marshal(report.StatusData)
	additionalDataJson, _ := json.Marshal(report.AdditionalData)

	// Check for the presence of MetaData in StatusData
	mofApplied := 0
	for _, statusEntry := range report.StatusData {
		var entryMap map[string]interface{}
		if err := json.Unmarshal([]byte(statusEntry), &entryMap); err == nil {
			if _, ok := entryMap["MetaData"]; ok {
				mofApplied = 1
				break
			}
		}
	}

	// Reboot-derived state: the report is treated as unreliable, any
	// invalid/malformed value is considered "no reboot".
	rebootRequested := bool(report.RebootRequested)
	requester := extractRebootRequester(report.StatusData)

	// Insert into the database, in a single transaction with the update of the
	// node's derived state (reboot). If a step fails, everything is rolled back so
	// as not to leave an inconsistent partial state between reports.reboot_requested and
	// agents.reboot_*.
	database := db.Shared()
	if database != nil {
		now := time.Now().UTC()
		thr := 0
		win := 0
		if global.AppConfig != nil {
			thr = global.AppConfig.DSCPullServer.RebootLoopThreshold
			win = global.AppConfig.DSCPullServer.RebootLoopWindowMins
		}
		// Drift detection uses the DB (dsc_settings) as the authoritative source,
		// falling back to config.json then to the built-in defaults when a knob is
		// not configured (NULL). Centralizing it makes the setting consistent
		// across multiple application nodes.
		var driftCfg db.DriftConfig
		if settings, err := db.GetDscSettings(database); err == nil {
			cfg := schema.HTTPConfig{}
			if global.AppConfig != nil {
				cfg = global.AppConfig.DSCPullServer
			}
			driftCfg = db.ResolveDriftConfig(settings, cfg)
		}

		tx, err := database.Begin()
		if err != nil {
			log.Printf("[SENDREPORT] Error starting transaction: %v", err)
		} else {
			txFailed := false
			reportId := int64(0)

			// A DSC job_id belongs to a single node. A node may re-send (update) a
			// report it already owns, but must never overwrite or claim another
			// node's report by reusing its job_id (GHSA-j7jm-8j59-cf2x): the update
			// is scoped to (job_id, agent_id), and a job_id owned by another node is
			// refused rather than reattributed to the caller.
			var owned, foreign int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM reports WHERE job_id = ? AND agent_id = ?`, report.JobId, agentId).Scan(&owned); err != nil {
				log.Printf("[SENDREPORT] Error SELECT COUNT (owned) on reports: %v", err)
			}
			if err := tx.QueryRow(`SELECT COUNT(*) FROM reports WHERE job_id = ? AND agent_id <> ?`, report.JobId, agentId).Scan(&foreign); err != nil {
				log.Printf("[SENDREPORT] Error SELECT COUNT (foreign) on reports: %v", err)
			}
			switch {
			case owned > 0:
				log.Printf("[SENDREPORT] Updating report in database: agent_id=%s, job_id=%s, operation_type=%s", agentId, report.JobId, report.OperationType)
				_, err = tx.Exec(`UPDATE reports SET 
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
					string(errorsJson),
					string(statusDataJson),
					string(additionalDataJson),
					mofApplied,
					string(reportBody),
					report.JobId,
					agentId,
				)
				if err != nil {
					log.Printf("[SENDREPORT] Error updating report in database: %v", err)
					txFailed = true
				}
				if !txFailed {
					_ = tx.QueryRow(`SELECT id FROM reports WHERE job_id = ? AND agent_id = ?`, report.JobId, agentId).Scan(&reportId)
				}
			case foreign > 0:
				log.Printf("[SENDREPORT] Refusing job_id=%q for agent_id=%q: already owned by another node", report.JobId, agentId)
				txFailed = true
			default:
				log.Printf("[SENDREPORT] Inserting report in database: agent_id=%s, job_id=%s, operation_type=%s", agentId, report.JobId, report.OperationType)
				insRes, err := tx.Exec(`INSERT INTO reports (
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
					string(errorsJson),
					string(statusDataJson),
					string(additionalDataJson),
					mofApplied,
					string(reportBody),
					db.NowValue(global.AppConfig.Database.Driver),
				)
				if err != nil {
					log.Printf("[SENDREPORT] Error inserting report in database: %v", err)
					txFailed = true
				} else if id, e := insRes.LastInsertId(); e == nil {
					reportId = id
				}
			}
			// Always update the agent heartbeat. The frontend assumes a storage in
			// UTC (parseUtc adds 'Z'), so the timestamp is bound via NowValue
			// (driver-aware format) rather than a DB-local CURRENT_TIMESTAMP.
			_, err = tx.Exec("UPDATE agents SET last_communication = ? WHERE agent_id = ?", db.NowValue(global.AppConfig.Database.Driver), agentId)
			if err != nil {
				log.Printf("[SENDREPORT] Error updating last_communication: %v", err)
				txFailed = true
			}

			if mofApplied == 1 {
				hasError := 1
				state := "Failure"
				if strings.ToLower(strings.TrimSpace(report.Status)) == "success" {
					hasError = 0
					state = "Success"
				}
				_, err = tx.Exec("UPDATE agents SET has_error_last_report = ?, state = ? WHERE agent_id = ?", hasError, state, agentId)
				if err != nil {
					log.Printf("[SENDREPORT] Error updating has_error_last_report/state: %v", err)
					txFailed = true
				}
				// Progressive rollout: promote the node to the "applied" version it
				// reports (the MOF it actually consumed). Applies regardless of the
				// outcome; the gate separately requires Success (validated) before a
				// downstream ring opens.
				if !txFailed && db.RolloutEnabled(database) {
					if checksum := db.ReportChecksum(report.StatusData); checksum != "" {
						if err := db.SetAgentAppliedConfigTx(tx, global.AppConfig.Database.Driver, agentId, db.AgentConfigName(database, agentId), checksum); err != nil {
							log.Printf("[SENDREPORT] Error recording applied config for rollout: %v", err)
							txFailed = true
						}
					}
				}
			} else {
				log.Printf("[SENDREPORT] Report ignored for web state (mof_applied=0): agent_id=%s, job_id=%s, operation_type=%s", agentId, report.JobId, report.OperationType)
			}

			if txFailed {
				_ = tx.Rollback()
				log.Printf("[SENDREPORT] Transaction rolled back (report not persisted): agent_id=%s, job_id=%s", agentId, report.JobId)
			} else {
				// Update of the derived reboot state, in the same transaction.
				if err := db.ApplyRebootReportState(tx, agentId, rebootRequested, requester, now, thr, win); err != nil {
					log.Printf("[SENDREPORT] Error applying reboot report state: %v", err)
					_ = tx.Rollback()
				} else if err := applyErrorGroups(tx, agentId, report, now, reportId, driftCfg); err != nil {
					log.Printf("[SENDREPORT] Error applying error groups: %v", err)
					_ = tx.Rollback()
				} else if err := tx.Commit(); err != nil {
					log.Printf("[SENDREPORT] Error committing transaction: %v", err)
				}
			}
		}
	}

	// Signals to the node, if applicable, that its certificate is in the renewal
	// window (DSC-certificateRotation header, §2.2.2.8).
	maybeSetCertificateRotationHeader(w, database, agentId)

	w.Header().Set("ProtocolVersion", "2.0")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("{}"))
}

// applyErrorGroups groups, in the current transaction, the report errors
// (report level + failed resources) into derived groups. The categorization
// rules and the daily fingerprint limit come from the configuration.
func applyErrorGroups(tx *sql.Tx, agentId string, report schema.DscReport, now time.Time, reportId int64, driftCfg db.DriftConfig) error {
	var rules []schema.CategoryRule
	dailyLimit := 0
	if global.AppConfig != nil {
		rules = global.AppConfig.DSCPullServer.ErrorCategories
		dailyLimit = global.AppConfig.DSCPullServer.ErrorFingerprintDailyLimit
	}
	if err := db.ApplyErrorGroupsTx(tx, db.ErrorGroupWriteInput{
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
		return db.ApplyDriftTx(tx, db.DriftInput{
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
