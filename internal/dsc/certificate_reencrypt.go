package dsc

import (
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// A node whose certificate changed cannot read the credentials of its MOF any more. Its
// target, compiled again, goes through the gates like any version. While its ring is
// closed, the node may only get the version that it already runs, encrypted for its new
// certificate (#118).

// fixedCommit compiles from one given commit.
type fixedCommit string

func (c fixedCommit) Get() (string, bool, error) { return string(c), true, nil }

func (c fixedCommit) Set(string) error { return fmt.Errorf("the commit %s is fixed", string(c)) }

// reencryptRunningVersion encrypts the version that a node runs for its new certificate.
// targetCompiled tells whether the target was compiled just before. Nothing is given when the commit of the version is not
// known, or when its content would not be the same.
func reencryptRunningVersion(database *sql.DB, repoSettings store.ConfigurationRepoSettings, agentID, nodeName string, targetCompiled bool) {
	// Without rings, the target is never held back.
	if rings, err := store.RolloutSwitch(database); err != nil || !rings {
		return
	}
	if err := compileRunningVersion(database, repoSettings, agentID, nodeName, targetCompiled); err != nil {
		logs.Warnf("[RECOMPILE] The version that %s runs was not encrypted for its new certificate, the node waits for its ring: %v", nodeName, err)
	}
}

func compileRunningVersion(database *sql.DB, repoSettings store.ConfigurationRepoSettings, agentID, nodeName string, targetCompiled bool) error {
	running, found, err := store.GetRunningVersion(database, agentID)
	if err != nil {
		return err
	}
	if !found || running.Commit == "" {
		return fmt.Errorf("the commit of this version is not known")
	}
	in, err := readNodeInputs(database, agentID, nodeName)
	if err != nil {
		return err
	}
	der, err := base64.StdEncoding.DecodeString(in.certificate)
	if err != nil || len(der) == 0 {
		return fmt.Errorf("the new certificate is not known")
	}
	sum := sha1.Sum(der)
	thumbprint := hex.EncodeToString(sum[:])
	if targetCompiled {
		if done, err := store.AllowTargetAsRunning(database, agentID, running, thumbprint); done || err != nil {
			return err
		}
	}
	repoConfig, err := nodeRepoConfig(database, repoSettings)
	if err != nil {
		return err
	}
	repoConfig.NodeFromImportedCommit = true
	repoConfig.ImportedCommit = fixedCommit(running.Commit)
	_, err = syncNode(repoConfig, in.configNames, nodeName, in.tags, in.certificate, func(compiled []service.CompiledConfiguration) (int, error) {
		return store.KeepReencryptedVersion(database, agentID, running, compiled, thumbprint)
	})
	return err
}

// heldByRing reports whether a ring holds a node back. A quarantine is not a ring, and an
// evaluation that failed proves nothing: both give no exception.
func heldByRing(decision store.GateDecision) bool {
	if !decision.Blocked || decision.GroupName == store.QuarantineGroupName {
		return false
	}
	switch decision.State {
	case store.GateStateClosed, store.GateStateManualWait, store.GateStateFrozen, store.GateStatePaused:
		return true
	}
	return false
}

// reencryptedMof returns the version that a node runs, encrypted for its new certificate, and
// why its ring is closed. It returns nil when the usual rules apply. The caller has
// refused a node in quarantine, or whose registration waits for an approval.
func reencryptedMof(s *store.NodeStore, agentID, configName string, kept store.MaintenanceVersion) ([]byte, string) {
	if kept.InMaintenance {
		return nil, ""
	}
	decision, err := store.PullGateDecisionRefreshed(s.DB(), agentID)
	if err != nil || !heldByRing(decision) {
		return nil, ""
	}
	mof, _, err := s.ReencryptedMof(agentID, configName)
	if err != nil {
		slog.Error(fmt.Sprintf("[CONFIGURATIONCONTENT] Error reading the version of agentId=%q for its new certificate: %v", agentID, err))
	}
	if err != nil || mof == nil {
		return nil, ""
	}
	return mof, decision.Reason
}

// writeReencryptedAction tells a node held back by its ring to download the version that it
// runs, encrypted for its new certificate. It returns false, and writes nothing, when
// there is none or when the node already has it.
func writeReencryptedAction(w http.ResponseWriter, s *store.NodeStore, agentID string, in pullInputs, decision store.GateDecision) bool {
	if !heldByRing(decision) {
		return false
	}
	configName := store.AgentConfigName(s.DB(), agentID)
	_, checksum, err := s.ReencryptedMof(agentID, configName)
	if err != nil {
		slog.Error(fmt.Sprintf("[GETDSCACTION-NODE] Error reading the version of agentId=%q for its new certificate: %v", agentID, err))
	}
	if err != nil || checksum == "" || strings.EqualFold(checksum, reportedChecksum(in.body, configName)) {
		return false
	}
	slog.Info(fmt.Sprintf("[GETDSCACTION-NODE] agentId=%q gets the version that it runs, encrypted for its new certificate (ring closed: %s)", agentID, decision.Reason))
	if _, err := s.DB().Exec(`UPDATE agents SET last_communication = ? WHERE agent_id = ?`, store.NowValue(config.Current.Database.Driver), agentID); err != nil {
		slog.Error(fmt.Sprintf("[GETDSCACTION-NODE] Error updating last_communication for %s: %v", agentID, err))
	}
	details := make([]schema.DscActionDetail, 0, len(in.configNames))
	for _, name := range in.configNames {
		status := "OK"
		if strings.EqualFold(name, configName) {
			status = "GetConfiguration"
		}
		details = append(details, schema.DscActionDetail{ConfigurationName: name, Status: status})
	}
	maybeSetCertificateRotationHeader(w, s.DB(), agentID)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ProtocolVersion", "2.0")
	_ = json.NewEncoder(w).Encode(schema.DscActionResponse{NodeStatus: "GetConfiguration", Details: details})
	return true
}

// reportedChecksum returns the checksum that a node gave for a configuration. A node with a
// single configuration may leave its name out.
func reportedChecksum(body []byte, configName string) string {
	var status schema.ClientBody
	if json.Unmarshal(body, &status) != nil {
		return ""
	}
	for _, cs := range status.ClientStatus {
		if cs.ConfigurationName == "" || strings.EqualFold(cs.ConfigurationName, configName) {
			return cs.Checksum
		}
	}
	return ""
}
