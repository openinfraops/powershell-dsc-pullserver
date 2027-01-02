package dsc

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// findPreEnrolment is a variable, so that a test can make it fail.
var findPreEnrolment = store.FindPreEnrolment

// findTrashedPreEnrolment looks for the pre-enrolment that waits for a node whose agent_id is in
// the trash. The node kept this id: without a decision, it would register in the trash and
// be served nothing (#138). It writes a response and returns false on a database error.
func (f *registerFlow) findTrashedPreEnrolment(tempAgentID string, tempErr error) bool {
	unreadable := tempErr != nil && !errors.Is(tempErr, sql.ErrNoRows) && !errors.Is(tempErr, store.ErrPreEnrolmentIgnored)
	if f.isNewNode {
		if unreadable {
			// Without its pre-enrolment, the node would register without its tags, for good.
			logs.Errorf("[REGISTER] Error looking for the pre-enrolment of agentId=%q: %v", f.agentId, tempErr)
			http.Error(f.w, "Internal server error", http.StatusInternalServerError)
		}
		return !unreadable
	}
	name := ""
	trashed, err := store.QueryOptional(f.database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ? AND deleted_at IS NOT NULL`, f.agentId), &name)
	if err == nil && trashed && unreadable {
		err = tempErr
	}
	if err != nil {
		logs.Errorf("[REGISTER] Error looking for agentId=%q in the trash: %v", f.agentId, err)
		http.Error(f.w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	if trashed && !errors.Is(tempErr, sql.ErrNoRows) {
		f.fromTrash, f.trashedPreEnrolment, f.trashedName = true, tempAgentID, name
	}
	return true
}

// reenrolFromTrash decides for a node in the trash that is pre-enrolled again. It is refused,
// unless the setting reenroll_trashed_nodes is on. The re-registration policy still
// applies: another certificate needs a policy that accepts it. When the node is accepted,
// it starts again as a new node, with the tags of its new pre-enrolment only.
//
// It writes a response and returns false when the registration is refused.
func (f *registerFlow) reenrolFromTrash() bool {
	refuse := func(reason string) bool {
		logs.Warnf("[REREGISTRATION] Rejected registration of agent_id=%s node_name=%s, which is in the trash: %s", f.agentId, logs.SanitizeLogMessage(f.nodeName), reason)
		auditReregistration(f.database, f.driver, f.agentId, f.nodeName, "", f.thumbprint, "", f.registrationType, f.ip, "trash", "trashed: "+reason)
		http.Error(f.w, "Forbidden: this node is in the trash", http.StatusForbidden)
		return false
	}
	fail := func(err error) bool {
		logs.Errorf("[REREGISTRATION] Error deciding for agent_id=%s, which is in the trash: %v", f.agentId, err)
		http.Error(f.w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	on, err := store.ReenrollTrashedNodes(f.database)
	if err != nil {
		return fail(err)
	}
	if !on {
		return refuse("reenroll_trashed_nodes is off. Restore or purge the node, or turn the setting on")
	}
	if !strings.EqualFold(strings.TrimSpace(f.trashedName), strings.TrimSpace(f.nodeName)) {
		return refuse("the pre-enrolment is for another name")
	}
	active, err := store.HasActiveNode(f.database, f.nodeName)
	if err != nil {
		return fail(err)
	}
	if active {
		return refuse("another node already has this name")
	}
	dec := ApplyReregistrationPolicy(f.database, f.driver, f.agentId, f.nodeName, f.thumbprint, f.ip, false, f.registrationType)
	switch dec.Action {
	case ReregError:
		return fail(errors.New("the re-registration policy could not be read"))
	case ReregReject, ReregPending:
		// Nobody can approve a node that is in the trash.
		return refuse(fmt.Sprintf("the re-registration policy (%s) does not accept this certificate", dec.Mode))
	}
	f.isNewNode = true
	f.tempAgentId, f.tempQueryErr = f.trashedPreEnrolment, nil
	f.dec = ReregDecision{Action: ReregAllow, Outcome: "not_applicable"}
	return true
}
