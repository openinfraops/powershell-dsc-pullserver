package store

import (
	"database/sql"
	"errors"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// NodeStore is the injected data-access handle for node-scoped operations
// (agents, reports, configurations). It is the first of the per-domain stores
// introduced by OPT6/F24: a handler receives the store and calls its methods
// instead of reaching for the process-wide db.Shared() pool, so a handler holds
// no sql.DB handle and runs no SQL of its own.
type NodeStore struct {
	db     *sql.DB
	driver string
}

// NewNodeStore builds the store for a connection pool and driver. driver must be
// one of "sqlite", "mssql"/"sqlserver"; an empty value falls back to the
// configured driver (or to the sqlite-compatible path when no configuration is
// loaded, which is the case in unit tests whose schema is sqlite).
func NewNodeStore(dbConn *sql.DB, driver string) *NodeStore {
	if driver == "" && config.Current != nil {
		driver = config.Current.Database.Driver
	}
	return &NodeStore{db: dbConn, driver: driver}
}

// DB exposes the underlying pool to request-aware helpers (certificate binding,
// identity resolution) that live in the handler packages. The returned handle is
// owned by the store and must never be closed by a handler.
func (s *NodeStore) DB() *sql.DB { return s.db }

// GetReport returns the raw JSON of the latest report for the given node and
// job, exactly as the node sent it (§3.11 of MS-DSCPM). It honours the dialect
// (LIMIT 1 on SQLite, TOP 1 on SQL Server). Returns sql.ErrNoRows when no
// matching report exists.
func (s *NodeStore) GetReport(agentID, jobID string) (string, error) {
	var query string
	if IsMSSQL(s.driver) {
		query = `SELECT TOP 1 raw_json FROM reports WHERE agent_id = ? AND job_id = ? ORDER BY created_at DESC`
	} else {
		query = `SELECT raw_json FROM reports WHERE agent_id = ? AND job_id = ? ORDER BY created_at DESC LIMIT 1`
	}
	var raw string
	err := s.db.QueryRow(query, agentID, jobID).Scan(&raw)
	return raw, err
}

// GetLatestReport returns the raw JSON of the most recent report of a node,
// honouring the dialect (LIMIT 1 / TOP 1). Returns sql.ErrNoRows when the node
// has no report.
func (s *NodeStore) GetLatestReport(agentID string) (string, error) {
	var query string
	if IsMSSQL(s.driver) {
		query = `SELECT TOP 1 raw_json FROM reports WHERE agent_id = ? ORDER BY created_at DESC`
	} else {
		query = `SELECT raw_json FROM reports WHERE agent_id = ? ORDER BY created_at DESC LIMIT 1`
	}
	var raw string
	err := s.db.QueryRow(query, agentID).Scan(&raw)
	return raw, err
}

// ConfigurationBoundToNode reports whether the named configuration is linked to
// the node (case-insensitive), preventing an arbitrary MOF download by name.
func (s *NodeStore) ConfigurationBoundToNode(agentID, configName string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM agent_configurations WHERE agent_id = ? AND LOWER(configuration_name) = LOWER(?)`, agentID, configName).Scan(&n)
	return n > 0, err
}

// TouchConfigurationUsage bumps the last_usage timestamp of the named
// configuration to the current time (case-insensitive). It is best-effort: the
// caller logs a failure and keeps serving the MOF.
func (s *NodeStore) TouchConfigurationUsage(configName string) error {
	return MaybeTouchConfigurationUsage(s.db, s.driver, configName)
}

// configurationUsageRefresh is the minimum age of last_usage before another
// write is needed. SQLite serialises writes, so refreshing on every node poll
// creates contention for a date only cleanup in days needs.
const configurationUsageRefresh = time.Hour

// MaybeTouchConfigurationUsage refreshes last_usage only when it is missing or
// older than configurationUsageRefresh. It reads before writing so SQLite does
// not take the write lock when the timestamp is already fresh.
func MaybeTouchConfigurationUsage(db *sql.DB, driver, configName string) error {
	var raw interface{}
	err := db.QueryRow(`SELECT last_usage FROM configuration_model WHERE LOWER(name) = LOWER(?)`, configName).Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if ts, ok := parseDBTime(raw); ok && time.Since(ts) < configurationUsageRefresh {
		return nil
	}
	_, err = db.Exec(`UPDATE configuration_model SET last_usage = ? WHERE LOWER(name) = LOWER(?)`, NowValue(driver), configName)
	return err
}

// ErrConfigurationChanging is returned by ReleasedMof when the configuration is
// published again at each attempt.
var ErrConfigurationChanging = errors.New("the configuration is being published")

// releasedMofAttempts bounds the attempts of ReleasedMof.
const releasedMofAttempts = 3

// ReleasedMof returns the published MOF of a configuration when released allows it.
//
// The MOF is read before the decision and must still be the published one after it. A
// version published in between is not the one that was decided on: serving it could
// bypass the rings (#54), and the previous one may have been published to be replaced.
// The decision is then taken again for the new version.
//
// ok is false when released refuses. The error is sql.ErrNoRows when the configuration
// does not exist.
func (s *NodeStore) ReleasedMof(configName string, released func() bool) (mof []byte, ok bool, err error) {
	for i := 0; i < releasedMofAttempts; i++ {
		var version, after string
		readErr := s.db.QueryRow(`SELECT mof_file, COALESCE(mof_sha256, '') FROM configuration_model WHERE LOWER(name) = LOWER(?)`, configName).Scan(&mof, &version)
		if !released() {
			return nil, false, nil
		}
		if readErr != nil {
			return nil, false, readErr
		}
		if err := s.db.QueryRow(`SELECT COALESCE(mof_sha256, '') FROM configuration_model WHERE LOWER(name) = LOWER(?)`, configName).Scan(&after); err != nil {
			return nil, false, err
		}
		if after == version {
			return mof, true, nil
		}
	}
	return nil, false, ErrConfigurationChanging
}

// MaintenanceVersion is what a node in maintenance may download.
type MaintenanceVersion struct {
	InMaintenance bool
	Mof           []byte // version that the node runs, nil when it is not known
	Current       bool   // it is also the version that the server publishes
}

// MaintenanceVersion returns the version that a node in maintenance runs, from its
// last report: it keeps this one, and gets no other. For any other node, only
// InMaintenance is set.
func (s *NodeStore) MaintenanceVersion(agentID, configName string) (MaintenanceVersion, error) {
	var v MaintenanceVersion
	var applied string
	found, err := QueryOptional(s.db.QueryRow(`SELECT COALESCE(maintenance, 0), COALESCE(applied_config_checksum, '') FROM agents WHERE agent_id = ?`, agentID), &v.InMaintenance, &applied)
	if isMissingColumn(err) {
		return MaintenanceVersion{}, nil // a database without maintenance
	}
	if err != nil || !found || !v.InMaintenance || applied == "" {
		return v, err
	}
	var current int
	_, err = QueryOptional(s.db.QueryRow(`SELECT mof_file, is_current FROM (
			SELECT id, mof_file, CASE WHEN LOWER(name) = LOWER(?) THEN 1 ELSE 0 END AS is_current,
				ROW_NUMBER() OVER (ORDER BY CASE WHEN LOWER(name) = LOWER(?) THEN 1 ELSE 0 END DESC, id DESC) AS rn
			FROM configuration_model
			WHERE LOWER(COALESCE(original_name, name)) = LOWER(?) AND UPPER(mof_sha256) = UPPER(?)
		) versions WHERE rn = 1`, configName, configName, configName, applied), &v.Mof, &current)
	v.Current = current == 1
	return v, err
}

// RotationForceFlag reads the force_cert_rotation flag of a node, reporting
// whether the row exists (found=false means the node is absent). A real DB error
// is returned so a serving path can fail closed.
func (s *NodeStore) RotationForceFlag(agentID string) (force int, found bool, err error) {
	found, err = QueryOptional(s.db.QueryRow(`SELECT CAST(force_cert_rotation AS INT) FROM agents WHERE agent_id = ?`, agentID), &force)
	return force, found, err
}

// NodeExists reports whether a node row exists for the id.
func (s *NodeStore) NodeExists(agentID string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, agentID).Scan(&n)
	return n > 0, err
}

// NodeName returns the node_name of a node, reporting whether the row exists
// (found=false when the node is absent). A real DB error is returned so a
// serving path can fail closed.
func (s *NodeStore) NodeName(agentID string) (string, bool, error) {
	var name string
	found, err := QueryOptional(s.db.QueryRow(`SELECT node_name FROM agents WHERE agent_id = ?`, agentID), &name)
	return name, found, err
}

// AgentConfigNames returns the configuration names linked to a node.
func (s *NodeStore) AgentConfigNames(agentID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// GetAgentByID loads a node's row into a schema.Agent. Returns sql.ErrNoRows when
// the node does not exist.
func (s *NodeStore) GetAgentByID(agentID string) (*schema.Agent, error) {
	row := s.db.QueryRow(`SELECT agent_id, internal_dsc_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, registered_at, last_communication, has_error_last_report, needs_recompile, force_cert_rotation, state, config_apply_state, config_apply_checked_at, reboot_pending, reboot_pending_since, reboot_requested_by, reboot_loop, reboot_request_count, deleted_at, deleted_by, persistent, reregistration_window_until, maintenance, maintenance_reason, maintenance_since FROM agents WHERE agent_id = ?`, agentID)
	a := &schema.Agent{}
	var hasErrorBool bool
	var needsRecompileBool bool
	var forceCertRotation bool
	var state, configApplyState, configApplyCheckedAt, deletedAt, deletedBy *string
	var rebootPending bool
	var rebootPendingSince, rebootRequestedBy *string
	var rebootLoop bool
	var rebootRequestCount int
	var reregWindowUntil *string
	var maintenanceReason, maintenanceSince *string
	err := row.Scan(&a.AgentId, &a.InternalDscID, &a.NodeName, &a.LCMVersion, &a.RegistrationType, &a.CertificateThumbprint, &a.CertificateSubject, &a.CertificateIssuer, &a.CertificateNotBefore, &a.CertificateNotAfter, &a.CertificatePublicKey, &a.CertificateKeyAlg, &a.RegisteredAt, &a.LastCommunication, &hasErrorBool, &needsRecompileBool, &forceCertRotation, &state, &configApplyState, &configApplyCheckedAt, &rebootPending, &rebootPendingSince, &rebootRequestedBy, &rebootLoop, &rebootRequestCount, &deletedAt, &deletedBy, &a.Persistent, &reregWindowUntil, &a.Maintenance, &maintenanceReason, &maintenanceSince)
	if err != nil {
		return nil, err
	}
	a.HasErrorLastReport = hasErrorBool
	a.NeedsRecompile = needsRecompileBool
	a.ForceCertRotation = forceCertRotation
	a.State = state
	a.ConfigApplyState = configApplyState
	a.ConfigApplyCheckedAt = configApplyCheckedAt
	a.RebootPending = rebootPending
	a.RebootPendingSince = rebootPendingSince
	a.RebootRequestedBy = rebootRequestedBy
	a.RebootLoop = rebootLoop
	a.RebootRequestCount = rebootRequestCount
	a.DeletedAt = deletedAt
	a.DeletedBy = deletedBy
	a.ReregistrationWindowUntil = reregWindowUntil
	a.MaintenanceReason = maintenanceReason
	a.MaintenanceSince = maintenanceSince
	return a, nil
}

// NodeThumbprint returns the current certificate thumbprint of a node, reporting
// whether the row exists (found=false when the node is absent). A real DB error
// is returned so a serving path can fail closed.
func (s *NodeStore) NodeThumbprint(agentID string) (string, bool, error) {
	var thumb string
	found, err := QueryOptional(s.db.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, agentID), &thumb)
	return thumb, found, err
}

// CertificateThumbprintInUse reports whether a node DIFFERENT from agentID
// already holds the given certificate thumbprint. A thumbprint must be unique
// across nodes: accepting an already-bound thumbprint on a rotation would let one
// node's identity be claimed by another using the same certificate (SEC2). A real
// DB error is returned so a serving path can fail closed.
func (s *NodeStore) CertificateThumbprintInUse(agentID, thumbprint string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM agents WHERE certificate_thumbprint = ? AND agent_id <> ?`, thumbprint, agentID).Scan(&n)
	return n > 0, err
}

// RotateCertificate replaces a node's certificate fields and clears the forced
// renewal flag (the rotation succeeded; the node must no longer be solicited
// ASAP). The public key and algorithm are kept when the request carried an empty
// value (COALESCE).
func (s *NodeStore) RotateCertificate(agentID string, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo string) error {
	_, err := s.db.Exec(`UPDATE agents SET certificate_thumbprint=?, certificate_subject=?, certificate_issuer=?, certificate_notbefore=?, certificate_notafter=?, certificate_public_key=COALESCE(NULLIF(?, ''), certificate_public_key), certificate_key_algorithm=COALESCE(NULLIF(?, ''), certificate_key_algorithm), force_cert_rotation=0 WHERE agent_id=?`,
		thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, agentID)
	return err
}

// SoftDeleteAgent moves a node to the trash (soft delete), recording who did it.
func (s *NodeStore) SoftDeleteAgent(driver, agentID, deletedBy string) error {
	return SoftDeleteAgent(s.db, driver, agentID, deletedBy)
}

// RestoreAgent brings a node out of the trash.
func (s *NodeStore) RestoreAgent(driver, agentID string) error {
	return RestoreAgent(s.db, driver, agentID)
}

// MarkAgentNeedsRecompile sets the needs_recompile flag on a node. It is the
// shared effect of a restore or a tag write.
func (s *NodeStore) MarkAgentNeedsRecompile(agentID string) error {
	_, err := s.db.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentID)
	return err
}
