package dsc

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// agentCompileWait bounds the wait for an in-progress compilation during a pull.
const agentCompileWait = 2 * time.Minute

// GetDscActionNodeHandlerWithId handles POST /PSDSCPullServer.svc/{id}/GetDscAction
// with agentId already extracted. It is a thin driver (OPT6/F23): the per-poll
// pre-checks and the node read live in resolvePullInputs, the frozen responses in
// writeFrozenOK and the ClientStatus processing in processClientStatus. The
// behaviour is unchanged from the single large function. The store is injected at
// route registration (OPT6/F24): the handler holds no sql.DB handle of its own.
func GetDscActionNodeHandlerWithId(s *store.NodeStore, w http.ResponseWriter, r *http.Request, agentId string) {
	database := s.DB()
	// OPT4/F19 — per-poll line; debug level (off unless log_level=debug).
	logs.Debugf("[GETDSCACTION-NODE] Start for agentId=%q", agentId)

	// Identity binding, node load, trash/pending checks, compile wait, body read
	// and the config-name fallback (OPT2/F17 + OPT6/F23). On refusal it writes the
	// response (403/404) and returns ok=false.
	in, ok := resolvePullInputs(w, r, database, agentId)
	if !ok {
		return
	}

	// A node in maintenance is frozen: it keeps its currently applied
	// configuration but is never assigned a new/updated one. We answer OK for
	// each of its configurations so the LCM stops pulling (gel strict). The
	// heartbeat is still refreshed so the node does not appear stale.
	if in.node.Maintenance {
		slog.Warn(fmt.Sprintf("[GETDSCACTION-NODE] agentId=%q is in maintenance, configuration frozen (no new assignment)", agentId))
		writeFrozenOK(w, database, agentId, in.configNames, true)
		return
	}

	// Progressive rollout: when the global "deploy by group" master switch is on
	// and the node's deployment-ring gate is closed (blocked by a dependency, a
	// manual promotion, an auto-freeze…), we freeze the node exactly like
	// maintenance: it keeps its currently applied configuration but is not
	// assigned a new/updated one. We answer OK so the LCM stops pulling. The
	// heartbeat is still refreshed so the node does not appear stale.
	if decision, err := store.PullGateDecisionRefreshed(database, agentId); err == nil && decision.Blocked {
		if writeReencryptedAction(w, s, agentId, in, decision) {
			return
		}
		slog.Warn(fmt.Sprintf("[GETDSCACTION-NODE] agentId=%q gated by rollout (group=%q, state=%s): %s", agentId, decision.GroupName, decision.State, decision.Reason))
		writeFrozenOK(w, database, agentId, in.configNames, false)
		return
	}

	// Process the node's ClientStatus objects (the "is your config up to date"
	// answer). On a hard error (no config at all) it writes a 404 and returns
	// ok=false.
	nodeStatus, details, ok := processClientStatus(w, database, agentId, in.configNames, in.body)
	if !ok {
		return
	}

	// Notify the node, if applicable, that its certificate is within the renewal
	// window (DSC-certificateRotation header, §2.2.2.8).
	maybeSetCertificateRotationHeader(w, database, agentId)

	resp := schema.DscActionResponse{
		NodeStatus: nodeStatus,
		Details:    details,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ProtocolVersion", "2.0")
	json.NewEncoder(w).Encode(resp)
}

// sha256SumHex computes the SHA-256 hash of a byte slice and returns the uppercase hex
func sha256SumHex(data []byte) string {
	h := sha256.Sum256(data)
	return strings.ToUpper(fmt.Sprintf("%X", h[:]))
}
