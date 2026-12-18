package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
	"log"
	"net/http"
	"strings"
)

// ConfigurationContentHandler handles GET /PSDSCPullServer.svc/{node}/{config}/ConfigurationContent
func ConfigurationContentHandler(w http.ResponseWriter, r *http.Request) {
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
	log.Printf("[CONFIGURATIONCONTENT] AgentId=%s ConfigName=%s", agentId, configName)
	dbConn := db.Shared()
	// Identity binding: the presented client certificate must match the node
	// (agentId) pulling the configuration. No effect if client certificate
	// validation is disabled (deployment that opted out of mTLS identity).
	if ok, cause := verifyNodeCertBinding(r, dbConn, agentId); !ok {
		log.Printf("[CONFIGURATIONCONTENT] Certificate-to-node binding refused for agentId=%q: %s", agentId, cause)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	// R16 — the "never served" promise of R3 must hold on every content endpoint,
	// not only GetDscAction. A quarantined node (no tag) can otherwise download its
	// MOF directly, because the agent_configurations link is created at enrollment.
	// Check the live quarantine first (immediate), then the persisted rollout gate
	// (a gated / frozen / paused ring must not be bypassed via the content URL).
	if db.IsAgentQuarantined(dbConn, agentId) {
		log.Printf("[CONFIGURATIONCONTENT] Refusing MOF to quarantined agentId=%q", agentId)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if decision, err := db.PullGateDecision(dbConn, agentId); err == nil && decision.Blocked {
		log.Printf("[CONFIGURATIONCONTENT] Refusing MOF to agentId=%q (gated: %s)", agentId, decision.Reason)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	// The requested configuration must be attached to this node: prevent
	// downloading any MOF by name.
	var linked int
	if err := dbConn.QueryRow("SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ? AND LOWER(configuration_name) = LOWER(?)", agentId, configName).Scan(&linked); err != nil {
		log.Printf("[CONFIGURATIONCONTENT] Error verifying configuration binding for agentId=%q: %v", agentId, err)
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return
	}
	if linked == 0 {
		log.Printf("[CONFIGURATIONCONTENT] Config '%s' not bound to node agentId=%q", configName, agentId)
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return
	}
	// Look up by name (without extension)
	log.Printf("[CONFIGURATIONCONTENT] Looking up MOF in database for configName='%s'", configName)
	// Update last_usage to the current UTC time for this configuration (case-insensitive)
	_, err := dbConn.Exec("UPDATE configuration_model SET last_usage = ? WHERE LOWER(name) = LOWER(?)", db.NowValue(global.AppConfig.Database.Driver), configName)
	if err != nil {
		log.Printf("[CONFIGURATIONCONTENT] Error updating last_usage: %v", err)
	}
	row := dbConn.QueryRow("SELECT mof_file FROM configuration_model WHERE LOWER(name) = LOWER(?)", configName)
	var data []byte
	if err := row.Scan(&data); err != nil {
		http.Error(w, "Configuration not found", http.StatusNotFound)
		return
	}
	// Compute the SHA256 checksum
	hash := sha256.Sum256(data)
	checksum := hex.EncodeToString(hash[:])
	// Audit the MOF download by the node (gap #3 of #95): record who pulled
	// what configuration and when.
	_ = db.InsertAudit(dbConn, global.AppConfig.Database.Driver, nodeActor(agentId), "configuration.download", "configuration_model",
		fmt.Sprintf("Configuration (MOF) downloaded by node: config_name=%s checksum=%s", configName, checksum),
		auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies))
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
