package dsc

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// pullInputs is the per-pull state resolved once by resolvePullInputs (OPT2/F17):
// the node row and the configuration names it is served.
type pullInputs struct {
	node        nodeRow
	configNames []string
	body        []byte
}

// resolvePullInputs performs the per-pull pre-checks and loads the node once. On
// refusal it writes the response (403/404) and returns ok=false. It is F23's
// split of the first half of GetDscActionNodeHandlerWithId; behaviour is
// unchanged.
func resolvePullInputs(w http.ResponseWriter, r *http.Request, database *sql.DB, agentId string) (pullInputs, bool) {
	var in pullInputs

	// Identity binding: the presented client certificate must match the node
	// requesting its DSC action. No effect if client certificate validation is
	// disabled.
	if ok, cause := verifyNodeCertBinding(r, database, agentId); !ok {
		slog.Warn(fmt.Sprintf("[GETDSCACTION-NODE] Certificate-to-node binding refused for agentId=%q: %s", agentId, cause))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return in, false
	}

	// Load the node once (OPT2/F17): a DB error is returned (not swallowed), so a
	// broken database never serves a configuration for a node it cannot read.
	node, err := loadNodeRow(database, agentId)
	if err != nil {
		slog.Warn(fmt.Sprintf("[GETDSCACTION-NODE] agentId=%q is trashed or does not exist, configuration not served", agentId))
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return in, false
	}
	// A node in the trash must no longer receive its configuration.
	if node.Deleted {
		slog.Warn(fmt.Sprintf("[GETDSCACTION-NODE] agentId=%q is trashed, configuration not served", agentId))
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return in, false
	}
	// A persistent node re-registered in approval mode (#87) awaits admin approval.
	if strings.EqualFold(node.State, "pending_reregistration") {
		slog.Warn(fmt.Sprintf("[GETDSCACTION-NODE] agentId=%q is pending re-registration approval, configuration not served", agentId))
		http.Error(w, "Configuration pending approval", http.StatusNotFound)
		return in, false
	}

	// If a compilation is in progress for this node, wait for it to finish.
	service.WaitForNodeCompile(node.NodeName, agentCompileWait)
	body, err := readBodyLimited(w, r, maxDSCRequestBody)
	if err != nil {
		return in, false
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))

	configNames := node.ConfigNames
	logs.Debugf("[GETDSCACTION-NODE] agentId=%q has %d linked configuration(s)", agentId, len(configNames))
	// If there is no config, add the agent's ID as the default config name.
	if len(configNames) == 0 {
		if strings.TrimSpace(node.NodeName) == "" {
			slog.Warn(fmt.Sprintf("[GETDSCACTION-NODE] No linked configuration or node name for agentId=%q", agentId))
			http.Error(w, "Configuration not found", http.StatusNotFound)
			return in, false
		}
		slog.Info(fmt.Sprintf("[GETDSCACTION-NODE] No linked configuration found for agentId=%q, using fallback configName=node_name:%s", agentId, node.NodeName))
		configNames = append(configNames, node.NodeName)
	}

	in.node = node
	in.configNames = configNames
	in.body = body
	return in, true
}

// writeFrozenOK answers the "keep your current configuration" OK response used
// when a node is frozen (maintenance) or gated. refreshState controls whether the
// node's state is promoted to 'OK' (maintenance does; the gated path only touches
// the heartbeat so a report-derived Success/Failure is preserved). behaviour is
// unchanged.
func writeFrozenOK(w http.ResponseWriter, database *sql.DB, agentId string, configNames []string, refreshState bool) {
	query := `UPDATE agents SET last_communication = ? WHERE agent_id = ?`
	if refreshState {
		query = `UPDATE agents SET last_communication = ?, state = CASE WHEN LOWER(COALESCE(state, '')) IN ('success', 'failure') THEN state ELSE 'OK' END WHERE agent_id = ?`
	}
	if _, err := database.Exec(query, store.NowValue(config.Current.Database.Driver), agentId); err != nil {
		slog.Error(fmt.Sprintf("[GETDSCACTION-NODE] Error updating last_communication for %s: %v", agentId, err))
	}
	details := make([]schema.DscActionDetail, 0, len(configNames))
	for _, name := range configNames {
		details = append(details, schema.DscActionDetail{ConfigurationName: name, Status: "OK"})
	}
	maybeSetCertificateRotationHeader(w, database, agentId)
	resp := schema.DscActionResponse{NodeStatus: "OK", Details: details}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ProtocolVersion", "2.0")
	_ = json.NewEncoder(w).Encode(resp)
}

// processClientStatus processes the node's ClientStatus objects (the "is your
// config up to date" answer). It returns the node status and the details list; on
// a hard error (no config at all) it writes a 404 and returns ok=false. behaviour
// is unchanged.
func processClientStatus(w http.ResponseWriter, database *sql.DB, agentId string, configNames []string, body []byte) (string, []schema.DscActionDetail, bool) {
	var cBody schema.ClientBody
	details := []schema.DscActionDetail{}
	nodeStatus := "GetConfiguration"

	if err := json.Unmarshal(body, &cBody); err != nil || len(cBody.ClientStatus) == 0 {
		// fallback: historical behavior, a single config
		if len(configNames) > 0 {
			for _, name := range configNames {
				details = append(details, schema.DscActionDetail{ConfigurationName: name, Status: "GetConfiguration"})
			}
		} else if agentId != "" {
			details = append(details, schema.DscActionDetail{ConfigurationName: agentId, Status: "GetConfiguration"})
		} else {
			http.Error(w, "No configuration found for this agent", http.StatusNotFound)
			return nodeStatus, details, false
		}
		return nodeStatus, details, true
	}

	allOk := true
	for _, cs := range cBody.ClientStatus {
		status := "GetConfiguration"
		configName := cs.ConfigurationName
		if configName == "" {
			if len(configNames) > 0 {
				configName = configNames[0]
			} else if agentId != "" {
				configName = agentId
			} else {
				http.Error(w, "No configuration found for this agent", http.StatusNotFound)
				return nodeStatus, details, false
			}
		}
		if cs.ChecksumAlgorithm == "SHA-256" && cs.Checksum != "" {
			logs.Debugf("[GETDSCACTION-NODE] Looking up MOF in database for configName='%s'", logs.SanitizeLogMessage(configName))
			// Item 8: compare against the stored mof_sha256 so the blob is not
			// re-read and re-hashed on every node poll. A row whose column is
			// NULL/empty (created before item 8, or a missed write path) falls
			// back to reading the blob once.
			hash := ""
			var storedHash sql.NullString
			err := database.QueryRow("SELECT mof_sha256 FROM configuration_model WHERE LOWER(name) = LOWER(?)", configName).Scan(&storedHash)
			if err != nil {
				slog.Warn(fmt.Sprintf("[GETDSCACTION-NODE] MOF not found for configName='%s': %v", logs.SanitizeLogMessage(configName), err))
				allOk = false
			} else {
				if storedHash.Valid && storedHash.String != "" {
					hash = storedHash.String
				} else {
					// NULL/empty column: fall back to the blob once (item-8 backfill
					// + write paths populate the column normally).
					var mofBytes []byte
					if err2 := database.QueryRow("SELECT mof_file FROM configuration_model WHERE LOWER(name) = LOWER(?)", configName).Scan(&mofBytes); err2 == nil {
						hash = store.MofSHA256(mofBytes)
					}
				}
				logs.Debugf("[GETDSCACTION-NODE] Config=%s, Hash sent=%s, Hash computed=%s", logs.SanitizeLogMessage(configName), logs.SanitizeLogMessage(cs.Checksum), hash)
				_, err := database.Exec("UPDATE configuration_model SET last_usage = ? WHERE LOWER(name) = LOWER(?)", store.NowValue(config.Current.Database.Driver), configName)
				logs.Debugf("[GETDSCACTION-NODE] Updating last_usage for configName='%s', err=%v", logs.SanitizeLogMessage(configName), err)
				// Progressive rollout: record the configuration version we served
				// to this node (the optimistic "in flight" value).
				_ = store.SetAgentServedConfig(database, config.Current.Database.Driver, agentId, configName, hash)
				if hash != "" && strings.EqualFold(hash, cs.Checksum) {
					status = "OK"
					if err != nil {
						slog.Error(fmt.Sprintf("[GETDSCACTION-NODE] Error updating last_usage: %v", err))
					}
				} else {
					allOk = false
				}
			}
		} else {
			allOk = false
		}
		details = append(details, schema.DscActionDetail{ConfigurationName: configName, Status: status})
	}

	if allOk {
		nodeStatus = "OK"
		// Update the heartbeat unconditionally, but only promote the state to 'OK'
		// when the node is not already carrying a report-derived outcome.
		_, err := database.Exec("UPDATE agents SET last_communication = ?, state = CASE WHEN LOWER(COALESCE(state, '')) IN ('success', 'failure') THEN state ELSE 'OK' END WHERE agent_id = ?", store.NowValue(config.Current.Database.Driver), agentId)
		if err != nil {
			slog.Error(fmt.Sprintf("[GETDSCACTION-NODE] Error updating last_communication state OK: %v", err))
		}
	}

	return nodeStatus, details, true
}
