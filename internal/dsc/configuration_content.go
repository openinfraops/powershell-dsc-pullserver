package dsc

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"log/slog"
	"net/http"
	"strings"
)

// ConfigurationContentHandler handles GET /PSDSCPullServer.svc/{node}/{config}/ConfigurationContent
//
// The store is injected at route registration (OPT6/F24): the handler holds no
// sql.DB handle and runs no SQL of its own.
func ConfigurationContentHandler(s *store.NodeStore, w http.ResponseWriter, r *http.Request) {
	nodeRaw := r.PathValue("node")
	configRaw := r.PathValue("config")
	// Extract the agentId from the DSC "Nodes(AgentId='...')" format (or
	// "(AgentId='...')", or a bare GUID). Without extraction, agentId contains
	// the whole "Nodes(AgentId='...')" wrapper: the certificate binding
	// (verifyNodeCertBinding) and the configuration binding (agent_configurations)
	// then never match the node row → 403 "unknown agent", even for an exact cert.
	agentId := utils.ExtractAgentId(nodeRaw)
	configName := configRaw
	// If the format is Configurations(ConfigurationName='test'), extract the name
	if strings.HasPrefix(configName, "Configurations(") && strings.HasSuffix(configName, ")") {
		inner := configName[len("Configurations(") : len(configName)-1]
		parts := strings.Split(inner, ",")
		for _, part := range parts {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) == 2 {
				k := strings.TrimSpace(kv[0])
				v := strings.Trim(kv[1], "'\"")
				if k == "ConfigurationName" {
					configName = v
				}
			}
		}
	}
	slog.Debug(fmt.Sprintf("[CONFIGURATIONCONTENT] AgentId=%s ConfigName=%s", agentId, configName))
	dbConn := s.DB()
	// Identity binding: the presented client certificate must match the node
	// (agentId) pulling the configuration. No effect if client certificate
	// validation is disabled (deployment that opted out of mTLS identity).
	if ok, cause := verifyNodeCertBinding(r, dbConn, agentId); !ok {
		slog.Warn(fmt.Sprintf("[CONFIGURATIONCONTENT] Certificate-to-node binding refused for agentId=%q: %s", agentId, cause))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	// R16 — the "never served" promise of R3 must hold on every content endpoint,
	// not only GetDscAction. A quarantined node (no tag) can otherwise download its
	// MOF directly, because the agent_configurations link is created at enrollment.
	// Check the live quarantine first (immediate), then the persisted rollout gate
	// (a gated / frozen / paused ring must not be bypassed via the content URL).
	// Fail closed: if we cannot determine the node's quarantine or gate state
	// because of a database error, we must not serve the MOF (F9/F20).
	awaiting, err := store.AgentAwaitsApproval(dbConn, agentId)
	if err != nil {
		slog.Error(fmt.Sprintf("[CONFIGURATIONCONTENT] Error reading the state of agentId=%q: %v", agentId, err))
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	if awaiting {
		slog.Warn(fmt.Sprintf("[CONFIGURATIONCONTENT] Refusing MOF to agentId=%q: re-registration awaits approval", agentId))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	quarantined, err := store.AgentQuarantineState(dbConn, agentId)
	if err != nil {
		slog.Error(fmt.Sprintf("[CONFIGURATIONCONTENT] Error checking quarantine for agentId=%q: %v", agentId, err))
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	if quarantined {
		slog.Warn(fmt.Sprintf("[CONFIGURATIONCONTENT] Refusing MOF to quarantined agentId=%q", agentId))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	kept, ok := versionInMaintenance(w, s, agentId, configName)
	if !ok {
		return
	}
	// The requested configuration must be attached to this node: prevent
	// downloading any MOF by name.
	linked, err := s.ConfigurationBoundToNode(agentId, configName)
	if err != nil {
		slog.Error(fmt.Sprintf("[CONFIGURATIONCONTENT] Error verifying configuration binding for agentId=%q: %v", agentId, err))
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return
	}
	if !linked {
		slog.Warn(fmt.Sprintf("[CONFIGURATIONCONTENT] Config '%s' not bound to node agentId=%q", configName, agentId))
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return
	}
	data, held := reencryptedMof(s, agentId, configName, kept)
	if data == nil {
		if data, ok = mofToServe(w, s, agentId, configName, kept); !ok {
			return
		}
	}
	// After the MOF is chosen: on SQLite, this write waits for a running import.
	if err := s.TouchConfigurationUsage(configName); err != nil {
		slog.Error(fmt.Sprintf("[CONFIGURATIONCONTENT] Error updating last_usage: %v", err))
	}
	// Compute the SHA256 checksum
	hash := sha256.Sum256(data)
	checksum := hex.EncodeToString(hash[:])
	// Audit the MOF download by the node (gap #3): record who pulled
	// what configuration and when.
	action, detail := "configuration.download", "Configuration (MOF) downloaded by node"
	if held != "" {
		action, detail = "configuration.download_held", fmt.Sprintf("Version that the node runs, encrypted for its new certificate, downloaded while its ring is closed (%s)", held)
	} else {
		// The target only: the version that the node already runs is not a deployment.
		recordServed(dbConn, agentId, configName, checksum)
	}
	_ = store.InsertAudit(dbConn, config.Current.Database.Driver, NodeActor(agentId), action, "configuration_model",
		fmt.Sprintf("%s: config_name=%s checksum=%s", detail, configName, checksum),
		auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
	// Notify the node, if applicable, that its certificate is within the renewal
	// window (DSC-certificateRotation header, §2.2.2.8).
	maybeSetCertificateRotationHeader(w, dbConn, agentId)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
	w.Header().Set("Checksum", strings.ToUpper(checksum))
	w.Header().Set("ChecksumAlgorithm", "SHA-256")
	w.Header().Set("ProtocolVersion", "2.0")
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}

// recordServed records the version sent to the node. GetDscAction only does it for a node
// that gives the checksum of its configuration, and a new node has none (#40). Only the
// configuration that the rings follow is recorded, when a node has several.
func recordServed(dbConn *sql.DB, agentId, configName, checksum string) {
	if !strings.EqualFold(store.AgentConfigName(dbConn, agentId), configName) {
		return
	}
	if err := store.SetAgentServedConfig(dbConn, config.Current.Database.Driver, agentId, configName, strings.ToUpper(checksum)); err != nil {
		slog.Error(fmt.Sprintf("[CONFIGURATIONCONTENT] Error recording the version served to agentId=%q: %v", agentId, err))
	}
}

// versionInMaintenance returns the version that a node in maintenance runs: it gets this
// one, never a new one (#41). It writes the refusal and returns ok=false when the
// version is not known.
func versionInMaintenance(w http.ResponseWriter, s *store.NodeStore, agentId, configName string) (store.MaintenanceVersion, bool) {
	kept, err := s.MaintenanceVersion(agentId, configName)
	if err != nil {
		slog.Error(fmt.Sprintf("[CONFIGURATIONCONTENT] Error reading the maintenance of agentId=%q: %v", agentId, err))
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return kept, false
	}
	if kept.InMaintenance && kept.Mof == nil {
		slog.Warn(fmt.Sprintf("[CONFIGURATIONCONTENT] Refusing MOF to agentId=%q: in maintenance, and the version that it runs is not known", agentId))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return kept, false
	}
	return kept, true
}

// mofToServe returns the MOF to send, once the ring of the node allows it. The version
// kept by a node in maintenance releases nothing: the ring is not asked, unless it is
// also the published one. It writes the refusal and returns ok=false otherwise.
func mofToServe(w http.ResponseWriter, s *store.NodeStore, agentId, configName string, kept store.MaintenanceVersion) ([]byte, bool) {
	if kept.InMaintenance {
		return kept.Mof, !kept.Current || ringAllows(w, s.DB(), agentId)
	}
	slog.Info(fmt.Sprintf("[CONFIGURATIONCONTENT] Looking up MOF in database for configName='%s'", configName))
	data, ok, err := s.ReleasedMof(configName, func() bool { return ringAllows(w, s.DB(), agentId) })
	switch {
	case errors.Is(err, store.ErrConfigurationChanging):
		slog.Warn(fmt.Sprintf("[CONFIGURATIONCONTENT] No MOF sent to agentId=%q: %v", agentId, err))
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
	case err != nil:
		http.Error(w, "Configuration not found", http.StatusNotFound)
	}
	return data, ok
}

// ringAllows checks the persisted gate of the node's ring. It writes the refusal and
// returns false when the ring is closed or cannot be read.
func ringAllows(w http.ResponseWriter, dbConn *sql.DB, agentId string) bool {
	decision, err := store.PullGateDecisionRefreshed(dbConn, agentId)
	if err != nil {
		slog.Error(fmt.Sprintf("[CONFIGURATIONCONTENT] Error evaluating gate for agentId=%q: %v", agentId, err))
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return false
	}
	if decision.Blocked {
		slog.Warn(fmt.Sprintf("[CONFIGURATIONCONTENT] Refusing MOF to agentId=%q (gated: %s)", agentId, decision.Reason))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return false
	}
	return true
}
