package store

import (
	"database/sql"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// currentDBDriver returns the active database driver for timestamp binding. A
// store function without a driver parameter (e.g. the repository sync write
// path) falls back to "sqlite" when the global config is not set (unit tests).
func currentDBDriver() string {
	if config.Current != nil {
		return config.Current.Database.Driver
	}
	return "sqlite"
}

// config_apply_state values (agents.config_apply_state). This is the
// deployment-status notion introduced in migration 0003, kept SEPARATE from
// agents.state (the last report result). See the 0003 migration header for the
// rationale.
const (
	// ConfigApplyStateApplied means the last report for the current target
	// checksum was a Success.
	ConfigApplyStateApplied = "applied"
	// ConfigApplyStatePending means a target exists but the node has not yet
	// reported it applied (not served, served but not applied, or still
	// reporting the previous checksum). This includes nodes held by a closed
	// gate or by quarantine.
	ConfigApplyStatePending = "pending"
	// ConfigApplyStateFailed means the last report for the target checksum was a
	// Failure.
	ConfigApplyStateFailed = "failed"
	// ConfigApplyStateUnknown means no configuration is linked, or the node
	// never reported a checksum (e.g. pre-enrolled).
	ConfigApplyStateUnknown = "unknown"
)

// BackfillConfigApplyState derives agents.config_apply_state for every row that
// has never been transitioned (config_apply_checked_at IS NULL). It is the
// startup step that runs right after Migrate (see the 0003 migration header);
// the current checksum cannot be computed in pure SQL (SQLite has no SHA-256),
// so it is done in Go and is idempotent (a second run finds no row with a NULL
// config_apply_checked_at and changes nothing).
//
// Rules (see storedConfigApplyState):
//   - applied   : applied_config_checksum equals the current target checksum
//   - failed    : same, but the last report was a Failure
//   - pending   : a configuration is linked and the checksum differs / is empty
//   - unknown   : no configuration linked, or the node never reported a checksum
//
// A row whose backfill fails is logged and skipped; it never blocks startup (the
// report/publish write path repairs it on the first transition).
func BackfillConfigApplyState(database *sql.DB, driver string) error {
	checksums, err := configurationChecksums(database)
	if err != nil {
		return err
	}

	rows, err := database.Query(`SELECT agent_id, COALESCE(state, ''), COALESCE(applied_config_checksum, '') FROM agents WHERE config_apply_checked_at IS NULL`)
	if err != nil {
		return err
	}
	type target struct {
		id, state, applied string
	}
	var todo []target
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.id, &t.state, &t.applied); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, t)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	now := NowValue(driver)
	updated := 0
	for _, t := range todo {
		state := storedConfigApplyState(t.state, t.applied, checksums[strings.ToLower(agentConfigName(database, t.id))])
		if _, err := database.Exec(`UPDATE agents SET config_apply_state = ?, config_apply_checked_at = ? WHERE agent_id = ? AND config_apply_checked_at IS NULL`, state, now, t.id); err != nil {
			logs.Errorf("backfill config_apply_state for agent %s: %v", t.id, err)
			continue
		}
		updated++
	}
	if updated > 0 {
		logs.Infof("backfilled config_apply_state for %d agent(s)", updated)
	}
	return nil
}

// configurationChecksums returns a map of lowercase configuration name -> stored
// MOF checksum (configuration_model.mof_sha256). BackfillMofSHA256 must run first
// so that every row has a value; no blob is read here.
func configurationChecksums(database *sql.DB) (map[string]string, error) {
	out := map[string]string{}
	rows, err := database.Query(`SELECT name, COALESCE(mof_sha256, '') FROM configuration_model`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, checksum string
		if err := rows.Scan(&name, &checksum); err != nil {
			return nil, err
		}
		out[strings.ToLower(name)] = checksum
	}
	return out, rows.Err()
}

// storedConfigApplyState derives config_apply_state from what the database knows
// (last applied checksum and last report result), without a new report.
func storedConfigApplyState(state, applied, target string) string {
	if !agentEnrolled(state) || strings.TrimSpace(target) == "" {
		return ConfigApplyStateUnknown
	}
	if applied == "" || !strings.EqualFold(applied, target) {
		return ConfigApplyStatePending
	}
	if strings.EqualFold(strings.TrimSpace(state), "failure") {
		return ConfigApplyStateFailed
	}
	return ConfigApplyStateApplied
}

// RefreshConfigApplyStateTx recomputes config_apply_state for one node after its
// target changed without a report: configuration assigned, removed, edited,
// renamed or deleted. It runs in the transaction that made the change.
func RefreshConfigApplyStateTx(tx *sql.Tx, driver, agentID string) error {
	var state, applied string
	err := tx.QueryRow(`SELECT COALESCE(state, ''), COALESCE(applied_config_checksum, '') FROM agents WHERE agent_id = ?`, agentID).Scan(&state, &applied)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	target := currentChecksumForConfigTx(tx, agentConfigNameExec(tx, agentID))
	_, err = tx.Exec(`UPDATE agents SET config_apply_state = ?, config_apply_checked_at = ? WHERE agent_id = ?`,
		storedConfigApplyState(state, applied, target), NowValue(driver), agentID)
	return err
}

// agentsTargetingConfigTx returns the nodes whose target is one of the given
// configuration names: linked to it, or bound to it through their node name.
func agentsTargetingConfigTx(tx *sql.Tx, names ...string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		rows, err := tx.Query(`SELECT agent_id FROM agent_configurations WHERE LOWER(configuration_name) = LOWER(?)
			UNION SELECT agent_id FROM agents WHERE LOWER(node_name) = LOWER(?)`, name, name)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// refreshConfigTargetsTx recomputes config_apply_state for every node targeting
// one of the given configuration names.
func refreshConfigTargetsTx(tx *sql.Tx, names ...string) error {
	ids, err := agentsTargetingConfigTx(tx, names...)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := RefreshConfigApplyStateTx(tx, currentDBDriver(), id); err != nil {
			return err
		}
	}
	return nil
}
