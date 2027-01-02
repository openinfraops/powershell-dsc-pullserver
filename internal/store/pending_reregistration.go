package store

import (
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// PendingReregistration is the identity presented by a node whose
// re-registration awaits the approval of an administrator. Until then the node
// keeps its current certificate: the request changes nothing by itself.
type PendingReregistration struct {
	// AgentID is the node the request applies to. NewAgentID is the id presented;
	// it differs when a node lost its LCM state and registers again by name.
	AgentID    string
	NewAgentID string

	NodeName         string
	LCMVersion       string
	RegistrationType string
	Thumbprint       string
	Subject          string
	Issuer           string
	NotBefore        string
	NotAfter         string
	PublicKey        string
	KeyAlgorithm     string
	CertificateDER   string
	// ConfigurationNames are the names requested by the node, applied on approval.
	ConfigurationNames []string
	IP                 string
	RequestedAt        string
}

// SavePendingReregistration stores the request, in place of an earlier one for
// the same node.
func SavePendingReregistration(database *sql.DB, driver string, p PendingReregistration) error {
	names, err := json.Marshal(p.ConfigurationNames)
	if err != nil {
		return err
	}
	tx, err := database.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := DeletePendingReregistrationTx(tx, p.AgentID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO pending_reregistrations (agent_id, new_agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, certificate_der, configuration_names, ip_address, requested_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.AgentID, p.NewAgentID, p.NodeName, p.LCMVersion, p.RegistrationType, p.Thumbprint, p.Subject, p.Issuer, p.NotBefore, p.NotAfter,
		p.PublicKey, p.KeyAlgorithm, p.CertificateDER, string(names), p.IP, NowValue(driver)); err != nil {
		return err
	}
	return tx.Commit()
}

// DeletePendingReregistrationTx removes the request of a node, if any.
func DeletePendingReregistrationTx(tx *sql.Tx, agentID string) error {
	_, err := tx.Exec(`DELETE FROM pending_reregistrations WHERE agent_id = ?`, agentID)
	return err
}

// DeletePendingReregistration is DeletePendingReregistrationTx outside a transaction.
func DeletePendingReregistration(database *sql.DB, agentID string) error {
	_, err := database.Exec(`DELETE FROM pending_reregistrations WHERE agent_id = ?`, agentID)
	return err
}

// GetPendingReregistration returns the request of a node, or nil.
func GetPendingReregistration(database *sql.DB, agentID string) (*PendingReregistration, error) {
	p := PendingReregistration{AgentID: agentID}
	var names string
	found, err := QueryOptional(database.QueryRow(`SELECT new_agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, certificate_der, configuration_names, ip_address, COALESCE(requested_at, '') FROM pending_reregistrations WHERE agent_id = ?`, agentID),
		&p.NewAgentID, &p.NodeName, &p.LCMVersion, &p.RegistrationType, &p.Thumbprint, &p.Subject, &p.Issuer, &p.NotBefore, &p.NotAfter,
		&p.PublicKey, &p.KeyAlgorithm, &p.CertificateDER, &names, &p.IP, &p.RequestedAt)
	if err != nil || !found {
		return nil, err
	}
	if err := json.Unmarshal([]byte(names), &p.ConfigurationNames); err != nil {
		return nil, err
	}
	return &p, nil
}

// ListPendingReregistrations returns what an administrator needs to decide on
// each request, by agent id.
func ListPendingReregistrations(database *sql.DB) (map[string]*schema.PendingReregistration, error) {
	out := map[string]*schema.PendingReregistration{}
	rows, err := database.Query(`SELECT agent_id, new_agent_id, node_name, certificate_thumbprint, certificate_subject, ip_address, COALESCE(requested_at, '') FROM pending_reregistrations`)
	if err != nil {
		if isMissingTable(err) {
			return out, nil
		}
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var p schema.PendingReregistration
		if err := rows.Scan(&id, &p.NewAgentID, &p.NodeName, &p.CertificateThumbprint, &p.CertificateSubject, &p.IPAddress, &p.RequestedAt); err != nil {
			return nil, err
		}
		out[id] = &p
	}
	return out, rows.Err()
}

// StatePendingReregistration is the state of a node whose identity was replaced
// before approval, as versions up to 2.0.0-rc2 did. Such a node is served nothing
// until it is approved. Newer requests are kept in pending_reregistrations.
const StatePendingReregistration = "pending_reregistration"

// AgentAwaitsApproval reports whether a node is in StatePendingReregistration.
func AgentAwaitsApproval(database *sql.DB, agentID string) (bool, error) {
	var state string
	if _, err := QueryOptional(database.QueryRow(`SELECT COALESCE(state, '') FROM agents WHERE agent_id = ?`, agentID), &state); err != nil {
		return false, err
	}
	return strings.EqualFold(state, StatePendingReregistration), nil
}
