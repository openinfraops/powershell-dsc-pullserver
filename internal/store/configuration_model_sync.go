package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

// ImportCompiledConfigurations stores generated MOFs using the same history contract as web uploads.
func ImportCompiledConfigurations(database *sql.DB, compiled []service.CompiledConfiguration) (int, error) {
	return ImportCompiledConfigurationsAndAssign(database, compiled, nil)
}

// ImportCompiledConfigurationsAndAssign also links the MOFs to their nodes.
//
// A MOF compiled again without any change is not a new version (sameCompiledMOF), and
// its node keeps its state: a node that failed stays in failure, so a ring frozen by
// that failure stays frozen.
func ImportCompiledConfigurationsAndAssign(database *sql.DB, compiled []service.CompiledConfiguration, nodeAgentIDs map[string]string) (int, error) {
	return importCompiled(database, compiled, nodeAgentIDs, approvalFollow{})
}

// ImportFirstConfigurations is ImportCompiledConfigurationsAndAssign for a pre-enrolled node
// that has just registered. It joins its ring with this MOF, so an approval of the ring
// that covered the node still does (#137).
func ImportFirstConfigurations(database *sql.DB, compiled []service.CompiledConfiguration, nodeAgentIDs map[string]string, agentID string) (int, error) {
	return importCompiled(database, compiled, nodeAgentIDs, approvalFollow{agentID: agentID, anyContent: true})
}

// ImportForNewCertificate is ImportCompiledConfigurationsAndAssign for a node whose
// certificate was replaced. When only its credentials change, this is not another version:
// an approval of the ring that covered the node still does (#118).
func ImportForNewCertificate(database *sql.DB, compiled []service.CompiledConfiguration, nodeAgentIDs map[string]string, agentID string) (int, error) {
	return importCompiled(database, compiled, nodeAgentIDs, approvalFollow{agentID: agentID})
}

// approvalFollow is the node whose approval follows its new MOF, if any. Without
// anyContent, only the encrypted credentials may change.
type approvalFollow struct {
	agentID    string
	anyContent bool
}

// importCompiled stores the MOFs and links them.
func importCompiled(database *sql.DB, compiled []service.CompiledConfiguration, nodeAgentIDs map[string]string, follow approvalFollow) (int, error) {
	changed := 0
	tx, err := database.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	approved := ""
	if follow.agentID != "" {
		approved = RingMemberDigestTx(tx, follow.agentID)
	}
	newLinks, linksChanged, err := assignCompiledConfigurationsTx(tx, compiled, nodeAgentIDs)
	if err != nil {
		return 0, err
	}
	sameVersion := !linksChanged

	for _, config := range compiled {
		name := strings.ToLower(strings.TrimSpace(config.Name))
		if name == "" || len(config.Data) == 0 {
			return 0, fmt.Errorf("invalid compiled configuration")
		}

		var existingID int64
		var existingMof []byte
		var existingCommit string
		err = tx.QueryRow(`SELECT id, mof_file, COALESCE(source_commit, '') FROM configuration_model WHERE name = ?`, name).Scan(&existingID, &existingMof, &existingCommit)
		if err != nil && err != sql.ErrNoRows {
			return 0, err
		}
		contentChanged := err == sql.ErrNoRows || !sameCompiledMOF(existingMof, config.Data)
		// Another commit can change a password, which the comparison cannot see.
		if contentChanged && (existingCommit == "" || existingCommit != config.Commit || !sameMOFButCredentials(existingMof, config.Data)) {
			sameVersion = false
		}
		if contentChanged {
			var previousID interface{}
			if err == nil {
				versionName := name + "-" + time.Now().UTC().Format("20060102_150405.000")
				if _, err := tx.Exec(`UPDATE configuration_model SET name = ? WHERE id = ?`, versionName, existingID); err != nil {
					return 0, err
				}
				previousID = existingID
			}
			if _, err := tx.Exec(`INSERT INTO configuration_model (name, original_name, previous_id, uploaded_by, mof_file, mof_sha256, source_commit) VALUES (?, ?, ?, ?, ?, ?, ?)`, name, name, previousID, "configuration_repo", config.Data, MofSHA256(config.Data), nullIfEmpty(config.Commit)); err != nil {
				return 0, err
			}
			// A pre-enrolled node does not move to pending_apply when receiving
			// a configuration: it stays in pre-enrollment until its effective
			// registration (register.go). This covers the current
			// waiting_for_registration state and the legacy pending_enroll state
			// (written by older versions).
			if _, err := tx.Exec(`UPDATE agents SET state = 'pending_apply', config_apply_state = 'pending', config_apply_checked_at = ? WHERE agent_id IN (SELECT agent_id FROM agent_configurations WHERE configuration_name = ?) AND LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll','pending_reregistration')`, NowValue(currentDBDriver()), name); err != nil {
				return 0, err
			}
			changed++
		} else if existingCommit == "" && config.Commit != "" {
			// Published before the commit was recorded: this commit gives the same MOF.
			if _, err := tx.Exec(`UPDATE configuration_model SET source_commit = ? WHERE id = ?`, config.Commit, existingID); err != nil {
				return 0, err
			}
		}
		if agentID := newLinks[name]; agentID != "" && !contentChanged {
			// The node gets a configuration it did not have. Same as above: do not move a pre-enrolled node out of its state
			// (waiting_for_registration / legacy pending_enroll) when the
			// configuration is assigned to it.
			if _, err := tx.Exec(`UPDATE agents SET state = 'pending_apply', config_apply_state = 'pending', config_apply_checked_at = ? WHERE agent_id = ? AND LOWER(COALESCE(state, '')) NOT IN ('waiting_for_registration','pending_enroll','pending_reregistration')`, NowValue(currentDBDriver()), agentID); err != nil {
				return 0, err
			}
		}
	}
	if follow.agentID != "" && (follow.anyContent || sameVersion) {
		if err := MoveApprovedMemberTx(tx, follow.agentID, approved, follow.agentID, RingMemberDigestTx(tx, follow.agentID)); err != nil {
			return 0, fmt.Errorf("approval of the ring of %s: %w", follow.agentID, err)
		}
	}
	if changed > 0 || linksChanged {
		// A compiled-configuration publish invalidates every persisted gate
		// decision (R10), so bump the global configuration revision atomically
		// with the content change. This lets the pull path reject a decision that
		// predates the publish at O(1) cost.
		if _, err := bumpConfigRevisionTx(tx); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return changed, nil
}

// assignCompiledConfigurationsTx links each node to the configurations compiled for it
// and to nothing else. It returns the links that did not exist (configuration name to
// agent id), and whether any node now has other configurations than before.
func assignCompiledConfigurationsTx(tx *sql.Tx, compiled []service.CompiledConfiguration, nodeAgentIDs map[string]string) (map[string]string, bool, error) {
	wanted := map[string][]string{}
	var agentIDs []string // in the order of the configurations
	for _, config := range compiled {
		name := strings.ToLower(strings.TrimSpace(config.Name))
		agentID := nodeAgentIDs[name]
		if agentID == "" {
			continue
		}
		if wanted[agentID] == nil {
			agentIDs = append(agentIDs, agentID)
		}
		wanted[agentID] = append(wanted[agentID], name)
	}
	newLinks := map[string]string{}
	changed := false
	for _, agentID := range agentIDs {
		linked, err := linkedConfigurationsTx(tx, agentID)
		if err != nil {
			return nil, false, err
		}
		if _, err := tx.Exec(`DELETE FROM agent_configurations WHERE agent_id = ?`, agentID); err != nil {
			return nil, false, err
		}
		for _, name := range wanted[agentID] {
			if _, err := tx.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, name); err != nil {
				return nil, false, err
			}
			if !linked[name] {
				newLinks[name] = agentID
				changed = true
			}
			delete(linked, name)
		}
		if len(linked) > 0 {
			changed = true // a link was removed
		}
	}
	return newLinks, changed, nil
}

// linkedConfigurationsTx returns the configurations linked to a node, in lower case.
func linkedConfigurationsTx(tx *sql.Tx, agentID string) (map[string]bool, error) {
	rows, err := tx.Query(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names[strings.ToLower(strings.TrimSpace(name))] = true
	}
	return names, rows.Err()
}
