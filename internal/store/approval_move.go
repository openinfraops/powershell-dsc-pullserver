package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// ringMemberDigest is what an approval records of a node: its configuration and the
// checksum of its MOF, hashed. The case of the name does not count: a node registers as
// NEW01 with a MOF compiled as new01.
func ringMemberDigest(configName, checksum string) string {
	h := sha256.Sum256([]byte(strings.ToLower(configName) + ":" + checksum))
	return strings.ToUpper(hex.EncodeToString(h[:]))[:32]
}

// RingMemberDigestTx returns the digest of a node as it is now.
func RingMemberDigestTx(tx *sql.Tx, agentID string) string {
	name := agentConfigNameExec(tx, agentID)
	return ringMemberDigest(name, currentChecksumForConfigTx(tx, name))
}

// MoveApprovedMemberTx makes the approval of a ring follow a node that changes without a
// new version: a pre-enrolled node that gets its real id, then its first MOF with its
// credentials (#137), or a node whose credentials are encrypted for a new certificate (#118). The approval must cover exactly what the node had before. If not,
// nothing changes, and the comparison of compareApproval decides as usual.
func MoveApprovedMemberTx(tx *sql.Tx, oldID, before, newID, after string) error {
	if oldID == newID && before == after {
		return nil
	}
	approvals, err := approvedMembersTx(tx)
	if err != nil {
		return err
	}
	for groupID, stored := range approvals {
		var nodes map[string]string
		if json.Unmarshal([]byte(stored), &nodes) != nil || nodes[oldID] != before {
			continue // an approval that cannot be read is reported by the evaluation of the ring
		}
		delete(nodes, oldID)
		nodes[newID] = after
		// The approval can be cancelled or given again in the meantime.
		if _, err := tx.Exec(`UPDATE group_gate SET approved_members = ? WHERE group_id = ? AND approved_members = ?`, encodeApprovedMembers(nodes), groupID, stored); err != nil {
			return err
		}
	}
	return nil
}

// approvedMembersTx returns the approved nodes of each ring that has an approval.
func approvedMembersTx(tx *sql.Tx) (map[int64]string, error) {
	rows, err := tx.Query(`SELECT group_id, approved_members FROM group_gate WHERE approved_version IS NOT NULL AND approved_members IS NOT NULL`)
	if err != nil {
		if isMissingTable(err) || isMissingColumn(err) {
			return nil, nil // before the deployment rings
		}
		return nil, err
	}
	defer rows.Close()
	approvals := map[int64]string{}
	for rows.Next() {
		var groupID int64
		var stored string
		if err := rows.Scan(&groupID, &stored); err != nil {
			return nil, err
		}
		approvals[groupID] = stored
	}
	return approvals, rows.Err()
}
