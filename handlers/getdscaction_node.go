package handlers

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// agentCompileWait bounds the wait for an in-progress compilation during a pull.
const agentCompileWait = 2 * time.Minute

// GetDscActionNodeHandlerWithId handles POST /PSDSCPullServer.svc/{id}/GetDscAction with agentId already extracted
func GetDscActionNodeHandlerWithId(w http.ResponseWriter, r *http.Request, agentId string) {
	database := db.Shared()
	log.Printf("[GETDSCACTION-NODE] Start for agentId=%q", agentId)

	// Identity binding: the presented client certificate must match the node
	// requesting its DSC action. No effect if client certificate validation is
	// disabled.
	if ok, cause := verifyNodeCertBinding(r, database, agentId); !ok {
		log.Printf("[GETDSCACTION-NODE] Certificate-to-node binding refused for agentId=%q: %s", agentId, cause)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	// A node in the trash must no longer receive its configuration: we return an
	// error so the LCM stops pulling the config.
	var notDeleted int
	if database != nil {
		_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL`, agentId).Scan(&notDeleted)
		if notDeleted == 0 {
			log.Printf("[GETDSCACTION-NODE] agentId=%q is trashed or does not exist, configuration not served", agentId)
			http.Error(w, "Configuration not found", http.StatusNotFound)
			return
		}
	}

	// A persistent node re-registered in approval mode (#87) awaits admin
	// approval: we do not serve its configuration (and thus no per-node secret)
	// while the state is 'pending_reregistration'.
	var pendingRereg int
	if database != nil {
		_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL AND LOWER(COALESCE(state, '')) = 'pending_reregistration'`, agentId).Scan(&pendingRereg)
		if pendingRereg > 0 {
			log.Printf("[GETDSCACTION-NODE] agentId=%q is pending re-registration approval, configuration not served", agentId)
			http.Error(w, "Configuration pending approval", http.StatusNotFound)
			return
		}
	}

	// If a compilation is in progress for this node (registration or recompile),
	// wait for it to finish: the configuration must be ready before the pull.
	var waitingNode string
	_ = database.QueryRow(`SELECT node_name FROM agents WHERE agent_id = ?`, agentId).Scan(&waitingNode)
	service.WaitForNodeCompile(waitingNode, agentCompileWait)
	// Log the received body and headers for debugging
	body, err := readBodyLimited(w, r, maxDSCRequestBody)
	if err != nil {
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))

	// Load configuration names from the database
	var configNames []string
	rows, err := database.Query(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, agentId)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err == nil {
				log.Printf("[GETDSCACTION-NODE] Configuration name found for agent %s: %s", agentId, name)
				configNames = append(configNames, name)
			}
		}
	} else {
		log.Printf("[GETDSCACTION-NODE] Error opening database: %v", err)
	}

	// Check that there is at least one configuration in the database for this agent

	row := database.QueryRow("SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ?", agentId)
	var count int
	if err := row.Scan(&count); err != nil {
		log.Printf("[GETDSCACTION-NODE] COUNT query failed for agentId=%q err=%v", agentId, err)
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return
	}
	log.Printf("[GETDSCACTION-NODE] agentId=%q has %d linked configuration(s)", agentId, count)
	// If there is no config, add the agent's ID as the default config name
	if count == 0 {
		var nodeName string
		if err := database.QueryRow(`SELECT node_name FROM agents WHERE agent_id = ?`, agentId).Scan(&nodeName); err != nil || strings.TrimSpace(nodeName) == "" {
			log.Printf("[GETDSCACTION-NODE] No linked configuration or node name for agentId=%q", agentId)
			http.Error(w, "Configuration not found", http.StatusNotFound)
			return
		}
		log.Printf("[GETDSCACTION-NODE] No linked configuration found for agentId=%q, using fallback configName=node_name:%s", agentId, nodeName)
		configNames = append(configNames, nodeName)
	}

	// Use the imported schemas
	var cBody schema.ClientBody
	nodeStatus := "GetConfiguration"
	details := []schema.DscActionDetail{}

	// A node in maintenance is frozen: it keeps its currently applied
	// configuration but is never assigned a new/updated one. We answer OK for
	// each of its configurations so the LCM stops pulling (gel strict). The
	// heartbeat is still refreshed so the node does not appear stale.
	var maintenance bool
	_ = database.QueryRow(`SELECT COALESCE(maintenance, 0) FROM agents WHERE agent_id = ?`, agentId).Scan(&maintenance)
	if maintenance {
		log.Printf("[GETDSCACTION-NODE] agentId=%q is in maintenance, configuration frozen (no new assignment)", agentId)
		_, _ = database.Exec("UPDATE agents SET last_communication = ?, state = CASE WHEN LOWER(COALESCE(state, '')) IN ('success', 'failure') THEN state ELSE 'OK' END WHERE agent_id = ?", db.NowValue(global.AppConfig.Database.Driver), agentId)
		for _, name := range configNames {
			details = append(details, schema.DscActionDetail{ConfigurationName: name, Status: "OK"})
		}
		maybeSetCertificateRotationHeader(w, database, agentId)
		resp := schema.DscActionResponse{NodeStatus: "OK", Details: details}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ProtocolVersion", "2.0")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	// Progressive rollout: when the global "deploy by group" master switch is on
	// and the node's deployment-ring gate is closed (blocked by a dependency, a
	// manual promotion, an auto-freeze…), we freeze the node exactly like
	// maintenance: it keeps its currently applied configuration but is not
	// assigned a new/updated one. We answer OK so the LCM stops pulling. The
	// heartbeat is still refreshed so the node does not appear stale.
	if decision, err := db.PullGateDecision(database, agentId); err == nil && decision.Blocked {
		log.Printf("[GETDSCACTION-NODE] agentId=%q gated by rollout (group=%q, state=%s): %s", agentId, decision.GroupName, decision.State, decision.Reason)
		_, _ = database.Exec("UPDATE agents SET last_communication = ? WHERE agent_id = ?", db.NowValue(global.AppConfig.Database.Driver), agentId)
		for _, name := range configNames {
			details = append(details, schema.DscActionDetail{ConfigurationName: name, Status: "OK"})
		}
		maybeSetCertificateRotationHeader(w, database, agentId)
		resp := schema.DscActionResponse{NodeStatus: "OK", Details: details}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ProtocolVersion", "2.0")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	if err := json.Unmarshal(body, &cBody); err == nil && len(cBody.ClientStatus) > 0 {
		// If there are multiple objects in ClientStatus, process each configuration
		allOk := true
		for _, cs := range cBody.ClientStatus {
			status := "GetConfiguration"
			configName := cs.ConfigurationName
			// Robust handling of the configuration name
			if configName == "" {
				if len(configNames) > 0 {
					configName = configNames[0]
				} else if agentId != "" {
					configName = agentId
				} else {
					http.Error(w, "No configuration found for this agent", http.StatusNotFound)
					return
				}
			}
			// Compute the hash on the correct file (linked to configName)
			if cs.ChecksumAlgorithm == "SHA-256" && cs.Checksum != "" {
				// Fetch the MOF from the database
				log.Printf("[GETDSCACTION-NODE] Looking up MOF in database for configName='%s'", logs.SanitizeLogMessage(configName))
				row := database.QueryRow("SELECT mof_file FROM configuration_model WHERE LOWER(name) = LOWER(?)", configName)
				var mofBytes []byte
				err := row.Scan(&mofBytes)
				if err != nil {
					log.Printf("[GETDSCACTION-NODE] MOF not found for configName='%s': %v", logs.SanitizeLogMessage(configName), err)
					allOk = false
				} else {
					hash := sha256SumHex(mofBytes)
					log.Printf("[GETDSCACTION-NODE] Config=%s, Hash sent=%s, Hash computed=%s", logs.SanitizeLogMessage(configName), logs.SanitizeLogMessage(cs.Checksum), hash)
					_, err := database.Exec("UPDATE configuration_model SET last_usage = ? WHERE LOWER(name) = LOWER(?)", db.NowValue(global.AppConfig.Database.Driver), configName)
					log.Printf("[GETDSCACTION-NODE] Updating last_usage for configName='%s', err=%v", logs.SanitizeLogMessage(configName), err)
					// Progressive rollout: record the configuration version we
					// served to this node (the optimistic "in flight" value); the
					// gate's validated computation is driven by the report-derived
					// applied_config_checksum via SendReport.
					_ = db.SetAgentServedConfig(database, agentId, configName, hash)
					if hash != "" && strings.EqualFold(hash, cs.Checksum) {
						status = "OK"
						if err != nil {
							log.Printf("[GETDSCACTION-NODE] Error updating last_usage: %v", err)
						}
					} else {
						allOk = false
					}
				}
			} else {
				allOk = false
			}
			details = append(details, schema.DscActionDetail{
				ConfigurationName: configName,
				Status:            status,
			})
		}
		if allOk {
			nodeStatus = "OK"
			// Update the heartbeat unconditionally, but only promote the state to
			// 'OK' when the node is not already carrying a report-derived outcome
			// (Success/Failure). GetAction answers "is your config up to date",
			// not "did your last apply succeed": overwriting a report Failure with
			// 'OK' here made a node with a failing DSC report appear as OK on the
			// Nodes page while /web/node still showed the Failure.
			_, err = database.Exec("UPDATE agents SET last_communication = ?, state = CASE WHEN LOWER(COALESCE(state, '')) IN ('success', 'failure') THEN state ELSE 'OK' END WHERE agent_id = ?", db.NowValue(global.AppConfig.Database.Driver), agentId)
			if err != nil {
				log.Printf("[GETDSCACTION-NODE] Error updating last_communication state OK: %v", err)
			}
		}
	} else {
		// fallback: historical behavior, a single config
		if len(configNames) > 0 {
			for _, name := range configNames {
				details = append(details, schema.DscActionDetail{
					ConfigurationName: name,
					Status:            "GetConfiguration",
				})
			}
		} else if agentId != "" {
			details = append(details, schema.DscActionDetail{
				ConfigurationName: agentId,
				Status:            "GetConfiguration",
			})
		} else {
			http.Error(w, "No configuration found for this agent", http.StatusNotFound)
			return
		}
	}

	// Notify the node, if applicable, that its certificate is within the renewal
	// window (DSC-certificateRotation header, §2.2.2.8).
	maybeSetCertificateRotationHeader(w, database, agentId)

	resp := schema.DscActionResponse{
		NodeStatus: nodeStatus,
		Details:    details,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ProtocolVersion", "2.0")
	json.NewEncoder(w).Encode(resp)
}

// sha256SumHex computes the SHA-256 hash of a byte slice and returns the uppercase hex
func sha256SumHex(data []byte) string {
	h := sha256.Sum256(data)
	return strings.ToUpper(fmt.Sprintf("%X", h[:]))
}
