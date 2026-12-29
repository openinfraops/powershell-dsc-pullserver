package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Deployment statuses. Every node outside the trash has exactly one, so the
// dashboard tiles always add up to the number of nodes. This is the only place
// that decides it: list, node page, dashboard and CSV all read DeploymentStatuses.
const (
	DeployNotEnrolled = "not_enrolled"
	DeployMaintenance = "maintenance"
	DeployQuarantined = "quarantined"
	DeployFailed      = "failed"
	DeployPending     = "pending"
	DeployDrift       = "drift"
	DeployUpToDate    = "up_to_date"
	DeployUnknown     = "unknown"
)

// AllDeploymentStatuses lists the statuses in display order.
var AllDeploymentStatuses = []string{DeployUpToDate, DeployPending, DeployFailed, DeployDrift,
	DeployQuarantined, DeployMaintenance, DeployNotEnrolled, DeployUnknown}

// DefaultSilentAfter is how long a node may stay without contact before a pending
// update is explained by its silence.
const DefaultSilentAfter = 4 * time.Hour

// DeploymentInfo is the deployment situation of one node.
type DeploymentInfo struct {
	Status string `json:"status"`
	// Reason explains a pending update. It is computed live and never stored.
	Reason           string `json:"reason,omitempty"`
	ConfigName       string `json:"config_name,omitempty"`
	TargetChecksum   string `json:"target_checksum,omitempty"`
	TargetDate       string `json:"target_date,omitempty"`
	TargetCommit     string `json:"target_commit,omitempty"`
	ServedChecksum   string `json:"served_checksum,omitempty"`
	ServedAt         string `json:"served_at,omitempty"`
	ServedCommit     string `json:"served_commit,omitempty"`
	AppliedChecksum  string `json:"applied_checksum,omitempty"`
	AppliedAt        string `json:"applied_at,omitempty"`
	AppliedCommit    string `json:"applied_commit,omitempty"`
	LastReportStatus string `json:"last_report_status,omitempty"`
	LastReportAt     string `json:"last_report_at,omitempty"`
}

type deployTarget struct{ checksum, date, commit string }

// mofVersion identifies a version of a configuration: its name, in lower case, and the
// checksum of its MOF, in upper case.
type mofVersion struct{ config, checksum string }

type deployGate struct{ state, reason string }

type deployNode struct {
	id, name, state, linked  string
	served, servedAt         string
	applied, appliedAt       string
	lastComm                 string
	maintenance, quarantined bool
	group                    sql.NullInt64
}

// deployFleet holds what is loaded once for the whole fleet.
type deployFleet struct {
	targets      map[string]deployTarget
	commits      map[mofVersion]string // the versions without a known commit are left out
	gates        map[int64]deployGate
	drift        map[string]bool
	reports      map[string]deployGate // state = status, reason = date
	quarantineOn bool
	rolloutOn    bool
	paused       bool
	now          time.Time
	silentAfter  time.Duration
}

// DeploymentStatuses returns the deployment situation of every node outside the
// trash, keyed by agent id. The number of queries does not depend on the number
// of nodes, and no MOF is read.
func DeploymentStatuses(database *sql.DB, now time.Time, silentAfter time.Duration) (map[string]DeploymentInfo, error) {
	f := deployFleet{now: now, silentAfter: silentAfter}
	if err := f.load(database, nil); err != nil {
		return nil, err
	}
	nodes, err := readDeployNodes(database, "")
	if err != nil {
		return nil, err
	}
	out := make(map[string]DeploymentInfo, len(nodes))
	for _, n := range nodes {
		out[n.id] = f.info(n)
	}
	return out, nil
}

// DeploymentStatusOf returns the deployment situation of one node, the same as
// DeploymentStatuses, without reading the reports of the others. ok is false when the
// node does not exist or is in the trash.
func DeploymentStatusOf(database *sql.DB, agentID string, now time.Time, silentAfter time.Duration) (d DeploymentInfo, ok bool, err error) {
	if agentID == "" {
		return d, false, nil
	}
	nodes, err := readDeployNodes(database, agentID)
	if err != nil || len(nodes) == 0 {
		return d, false, err
	}
	f := deployFleet{now: now, silentAfter: silentAfter}
	if err := f.load(database, &nodes[0]); err != nil {
		return d, false, err
	}
	return f.info(nodes[0]), true, nil
}

// readDeployNodes reads the nodes outside the trash, or only agentID when it is given.
func readDeployNodes(database *sql.DB, agentID string) ([]deployNode, error) {
	tm := func(col string) string { return gateTimeExpr(currentDriver(), col) }
	query := `SELECT a.agent_id, COALESCE(a.node_name, ''), COALESCE(a.state, ''), COALESCE(c.configuration_name, ''),
			COALESCE(a.served_config_checksum, ''), ` + tm("a.served_at") + `, COALESCE(a.applied_config_checksum, ''), ` + tm("a.applied_at") + `,
			` + tm("a.last_communication") + `, COALESCE(a.maintenance, 0), COALESCE(a.quarantined, 0), a.effective_group_id
		FROM agents a
		LEFT JOIN (SELECT agent_id, MIN(configuration_name) AS configuration_name FROM agent_configurations GROUP BY agent_id) c ON c.agent_id = a.agent_id
		WHERE a.deleted_at IS NULL`
	var args []interface{}
	if agentID != "" {
		query += ` AND a.agent_id = ?`
		args = append(args, agentID)
	}
	rows, err := database.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []deployNode
	for rows.Next() {
		var n deployNode
		if err := rows.Scan(&n.id, &n.name, &n.state, &n.linked, &n.served, &n.servedAt, &n.applied, &n.appliedAt,
			&n.lastComm, &n.maintenance, &n.quarantined, &n.group); err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

// configName is the configuration of the node, with the same fallback as agentConfigName.
func (n deployNode) configName() string {
	if n.linked == "" {
		return n.name
	}
	return n.linked
}

// load reads what the statuses need: for the whole fleet, or for the node only.
func (f *deployFleet) load(database *sql.DB, only *deployNode) error {
	var err error
	versions, drifts, lastReports := "", "", ""
	var versionArgs, nodeArgs []interface{}
	if only != nil {
		versions = ` WHERE LOWER(name) = ? OR LOWER(COALESCE(original_name, name)) = ?`
		config := strings.ToLower(only.configName())
		versionArgs = []interface{}{config, config}
		drifts, lastReports = ` AND agent_id = ?`, ` AND agent_id = ?`
		nodeArgs = []interface{}{only.id}
	}
	if f.quarantineOn, err = quarantineEnabled(database); err != nil {
		return err
	}
	if f.rolloutOn, err = rolloutEnabled(database); err != nil {
		return err
	}
	if f.paused, err = groupDeploymentPaused(database); err != nil {
		return err
	}
	tm := func(col string) string { return gateTimeExpr(currentDriver(), col) }

	f.targets = map[string]deployTarget{}
	f.commits = map[mofVersion]string{}
	// With "+id", SQLite reads idx_cfgmodel_versions instead of the table, which holds the MOFs.
	err = eachRow(database, `SELECT LOWER(name), LOWER(COALESCE(original_name, name)), COALESCE(mof_sha256, ''), COALESCE(source_commit, ''), `+tm("upload_date")+` FROM configuration_model`+versions+` ORDER BY +id`, versionArgs, func(scan func(...interface{}) error) error {
		var name, base string
		var t deployTarget
		if err := scan(&name, &base, &t.checksum, &t.commit, &t.date); err != nil {
			return err
		}
		f.targets[name] = t
		if t.commit != "" && t.checksum != "" {
			f.commits[mofVersion{base, strings.ToUpper(t.checksum)}] = t.commit
		}
		return nil
	})
	if err != nil {
		return err
	}
	f.gates = map[int64]deployGate{}
	err = eachRow(database, `SELECT group_id, COALESCE(state, ''), COALESCE(blocking_reason, '') FROM group_gate`, nil, func(scan func(...interface{}) error) error {
		var id int64
		var g deployGate
		if err := scan(&id, &g.state, &g.reason); err != nil {
			return err
		}
		f.gates[id] = g
		return nil
	})
	if err != nil {
		return err
	}
	f.drift = map[string]bool{}
	err = eachRow(database, `SELECT DISTINCT agent_id, UPPER(config_checksum) FROM drift_events WHERE status = 'open'`+drifts, nodeArgs, func(scan func(...interface{}) error) error {
		var id, checksum string
		if err := scan(&id, &checksum); err != nil {
			return err
		}
		f.drift[id+"|"+checksum] = true
		return nil
	})
	if err != nil {
		return err
	}
	// Last report that carried a configuration result, per node.
	f.reports = map[string]deployGate{}
	return eachRow(database, `SELECT agent_id, COALESCE(status, ''), `+tm("created_at")+` FROM reports
		WHERE id IN (SELECT MAX(id) FROM reports WHERE mof_applied = 1`+lastReports+` GROUP BY agent_id)`, nodeArgs, func(scan func(...interface{}) error) error {
		var id string
		var r deployGate
		if err := scan(&id, &r.state, &r.reason); err != nil {
			return err
		}
		f.reports[id] = r
		return nil
	})
}

func eachRow(database *sql.DB, query string, args []interface{}, fn func(scan func(...interface{}) error) error) error {
	rows, err := database.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows.Scan); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (f *deployFleet) info(n deployNode) DeploymentInfo {
	d := DeploymentInfo{ConfigName: n.configName(), ServedChecksum: n.served, ServedAt: n.servedAt, AppliedChecksum: n.applied, AppliedAt: n.appliedAt}
	t := f.targets[strings.ToLower(d.ConfigName)]
	d.TargetChecksum, d.TargetDate, d.TargetCommit = t.checksum, t.date, t.commit
	config := strings.ToLower(d.ConfigName)
	d.ServedCommit = f.commits[mofVersion{config, strings.ToUpper(n.served)}]
	d.AppliedCommit = f.commits[mofVersion{config, strings.ToUpper(n.applied)}]
	if d.TargetChecksum == "" {
		d.ConfigName = n.linked
	}
	last := f.reports[n.id]
	if last.state == "" && strings.EqualFold(n.state, "failure") {
		last.state = "Failure" // the report itself was purged by the retention task
	}
	d.LastReportStatus, d.LastReportAt = last.state, last.reason

	switch {
	case !agentEnrolled(n.state):
		d.Status = DeployNotEnrolled
	case n.maintenance:
		d.Status = DeployMaintenance
	case n.quarantined && f.quarantineOn:
		d.Status = DeployQuarantined
	case d.TargetChecksum == "":
		d.Status = DeployUnknown
	case !strings.EqualFold(n.applied, d.TargetChecksum):
		d.Status = DeployPending
		d.Reason = f.pendingReason(n, d)
	case last.state != "" && !strings.EqualFold(strings.TrimSpace(last.state), "success"):
		d.Status = DeployFailed
	case f.drift[n.id+"|"+strings.ToUpper(n.applied)]:
		d.Status = DeployDrift
	default:
		d.Status = DeployUpToDate
	}
	return d
}

// pendingReason explains why the target is not applied yet: first what holds the
// ring, then the silence of the node, then where the node is in the process.
func (f *deployFleet) pendingReason(n deployNode, d DeploymentInfo) string {
	if f.rolloutOn {
		if f.paused {
			return "Rollout paused for all rings"
		}
		if n.group.Valid {
			g := f.gates[n.group.Int64]
			switch g.state {
			case GateStateManualWait:
				return "Waiting for manual approval"
			case GateStateFrozen:
				return "Ring frozen"
			case GateStateClosed, GateStatePaused, GateStateError:
				if g.reason != "" {
					return "Gate closed: " + g.reason
				}
				return "Gate closed"
			}
		}
	}
	if last, ok := parseDBTimeString(n.lastComm); ok && f.now.Sub(last) > f.silentAfter {
		return fmt.Sprintf("Silent node: no contact for %d h", int(f.now.Sub(last).Hours()))
	}
	if strings.EqualFold(n.served, d.TargetChecksum) {
		return "Served, application not confirmed"
	}
	return "Available, not pulled yet"
}
