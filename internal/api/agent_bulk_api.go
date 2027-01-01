package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// bulkAgentReq is the common body of bulk operations on nodes.
type bulkAgentReq struct {
	AgentIDs       []string `json:"agent_ids"`
	Key            string   `json:"key"`
	Value          string   `json:"value"`
	ConfirmOverlap bool     `json:"confirm_overlap"`
}

// bulkAgentResult is the common response of bulk operations.
type bulkAgentResult struct {
	Processed int      `json:"processed"`
	Failed    int      `json:"failed"`
	Errors    []string `json:"errors"`
}

func decodeBulkAgentReq(r *http.Request) (*bulkAgentReq, error) {
	var req bulkAgentReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return nil, errors.New("invalid JSON body")
	}
	if len(req.AgentIDs) == 0 {
		return nil, errors.New("agent_ids is required")
	}
	// Deduplicates and ignores empty ids.
	seen := map[string]bool{}
	ids := make([]string, 0, len(req.AgentIDs))
	for _, id := range req.AgentIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("agent_ids is empty")
	}
	req.AgentIDs = ids
	return &req, nil
}

func writeBulkResult(w http.ResponseWriter, processed, failed int, errs []string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(bulkAgentResult{
		Processed: processed,
		Failed:    failed,
		Errors:    errs,
	})
}

// BulkAgentsRecompileHandler triggers the recompilation of the configuration of
// several nodes. Restricted to admins. The store is injected at route
// registration (OPT6/F24).
//
//	POST /api/v1/agents/bulk/recompile  {"agent_ids": ["..."]}
func BulkAgentsRecompileHandler(s *store.NodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		req, err := decodeBulkAgentReq(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}

		failed := 0
		var targets []dsc.RecompileTarget
		errs := []string{}
		for _, id := range req.AgentIDs {
			nodeName, found, err := s.NodeName(id)
			if err != nil || !found || strings.TrimSpace(nodeName) == "" {
				failed++
				errs = append(errs, id+": agent not found")
				continue
			}
			leftOut, err := dsc.PreEnrolmentLeftOut(s.DB(), id, nodeName)
			if err != nil {
				internalError(w, r, "agent_bulk: check the pre-enrolment", err)
				return
			}
			if leftOut {
				failed++
				errs = append(errs, id+": "+dsc.ActiveNodeHasNameMessage)
				continue
			}
			targets = append(targets, dsc.RecompileTarget{AgentID: id, NodeName: nodeName})
		}
		if len(targets) > 0 {
			if err := dsc.RecompileNodes(s.DB(), targets); err != nil {
				if !errors.Is(err, dsc.ErrNoRepository) {
					internalError(w, r, "agent_bulk: start the recompilation", err)
					return
				}
				writeBulkResult(w, 0, failed+len(targets), append(errs, noRepositoryMessage))
				return
			}
		}
		writeBulkResult(w, len(targets), failed, errs)
	}
}

// BulkAgentsTrashHandler moves several nodes to trash (soft delete).
//
//	POST /api/v1/agents/bulk/trash  {"agent_ids": ["..."]}
func BulkAgentsTrashHandler(s *store.NodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		req, err := decodeBulkAgentReq(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}

		deletedBy := currentUserEmail(r, s.DB())
		driver := config.Current.Database.Driver

		processed, failed := 0, 0
		errs := []string{}
		for _, id := range req.AgentIDs {
			if err := s.SoftDeleteAgent(driver, id, deletedBy); err != nil {
				failed++
				errs = append(errs, id+": "+err.Error())
				continue
			}
			_ = store.InsertAudit(s.DB(), driver, deletedBy, "trash", "agent", "Moved agent to trash: "+id, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
			processed++
		}
		writeBulkResult(w, processed, failed, errs)
	}
}

// BulkAgentsRestoreHandler brings several nodes out of the trash.
//
//	POST /api/v1/agents/bulk/restore  {"agent_ids": ["..."]}
func BulkAgentsRestoreHandler(s *store.NodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		req, err := decodeBulkAgentReq(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}

		deletedBy := currentUserEmail(r, s.DB())
		driver := config.Current.Database.Driver

		processed, failed := 0, 0
		errs := []string{}
		for _, id := range req.AgentIDs {
			if err := s.RestoreAgent(driver, id); err != nil {
				failed++
				errs = append(errs, id+": "+err.Error())
				continue
			}
			// On return from trash, the configuration must be recalculated.
			_ = s.MarkAgentNeedsRecompile(id)
			nodeName, _, _ := s.NodeName(id)
			dsc.TriggerNodeRecompileAsync(s.DB(), id, nodeName)
			_ = store.InsertAudit(s.DB(), driver, deletedBy, "restore", "agent", "Restored agent from trash: "+id, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
			processed++
		}
		writeBulkResult(w, processed, failed, errs)
	}
}

// BulkAgentsTagsHandler applies a key/value tag to several nodes.
//
//	PUT /api/v1/agents/bulk/tags  {"agent_ids": ["..."], "key": "env", "value": "prod"}
func BulkAgentsTagsHandler(s *store.TagStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		req, err := decodeBulkAgentReq(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.Key) == "" || strings.TrimSpace(req.Value) == "" {
			http.Error(w, "key and value are required", http.StatusBadRequest)
			return
		}
		if !auth.IsAdmin(r, s.DB()) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}

		driver := config.Current.Database.Driver
		// SEC2/F31 — a bulk tag that would make ANY node match rules of two rings is
		// refused (409) unless the operator confirms the overlap.
		overlapping := []string{}
		for _, id := range req.AgentIDs {
			if matched, err := s.MatchingGroupsAfterTagAdd(id, req.Key, req.Value); err == nil && len(matched) > 1 {
				overlapping = append(overlapping, id)
			}
		}
		if len(overlapping) > 0 && !req.ConfirmOverlap {
			tagOverlapResponseBulk(w, overlapping, req.Key, req.Value)
			return
		}
		// F1/F9 — Resolve every node's quarantine state BEFORE writing any tag, so a
		// database error aborts the whole bulk operation with no partial state: no
		// tag written and no audit emitted. The pre-computed "wasQuarantined" is the
		// state before this batch's write, which is independent of the other nodes
		// in the batch. (The older IsAgentQuarantined helper failed open on a DB
		// error, silently treating an unresolved node as "not quarantined".)
		wasQuarantined := make([]bool, len(req.AgentIDs))
		for i, id := range req.AgentIDs {
			q, err := s.AgentQuarantineState(id)
			if err != nil {
				logs.Errorf("BulkAgentsTagsHandler: DB error resolving quarantine state for %s: %s", id, err.Error())
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
			wasQuarantined[i] = q
		}

		processed, failed := 0, 0
		errs := []string{}
		changes := []string{}
		released := []dsc.RecompileTarget{}
		for i, id := range req.AgentIDs {
			prev := tagValuesForAudit(s.DB(), id, req.Key)
			if err := s.SetAgentTag(id, req.Key, req.Value); err != nil {
				failed++
				errs = append(errs, id+": "+err.Error())
				continue
			}
			// F1 — a tag change makes the configuration stale and must refresh the
			// node's membership/quarantine state. The bulk path previously wrote only
			// needs_recompile, so a node tagged in bulk stayed stuck (quarantined, or
			// never compiled). Refresh here; the recompiles are batched below.
			refreshAgentAfterTagWrite(s, id)
			// A node that was quarantined before the write is released (and
			// recompiled) only if it is now classifiable. Fail closed on a DB error:
			// we cannot prove it left quarantine, so we do not release/recompile it.
			if wasQuarantined[i] {
				nowQuarantined, err := s.AgentQuarantineState(id)
				if err != nil {
					logs.Errorf("BulkAgentsTagsHandler: DB error re-checking quarantine for %s: %s", id, err.Error())
				} else if !nowQuarantined {
					nodeName, _, _ := s.NodeName(id)
					released = append(released, dsc.RecompileTarget{AgentID: id, NodeName: nodeName})
				}
			}
			changes = append(changes, id+"{"+prev+"->"+req.Value+"}")
			processed++
		}
		if len(released) > 0 {
			// Coalesce: one background goroutine compiles every node that left
			// quarantine, instead of firing one goroutine per node (F1).
			dsc.TriggerNodeRecompilesAsync(s.DB(), released)
		}
		if processed > 0 {
			_ = store.InsertAudit(s.DB(), driver, currentUserEmail(r, s.DB()),
				"tag.set", "agent",
				fmt.Sprintf("Bulk set tag %s=%s on %d agent(s): %s", req.Key, req.Value, processed, strings.Join(changes, ", ")),
				auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
			if req.ConfirmOverlap && len(overlapping) > 0 {
				_ = store.InsertAudit(s.DB(), driver, currentUserEmail(r, s.DB()),
					"tag.overlap.confirm", "agent",
					fmt.Sprintf("Admin confirmed an overlapping bulk tag %s=%s on %d agent(s)", req.Key, req.Value, len(overlapping)),
					auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
			}
		}
		writeBulkResult(w, processed, failed, errs)
	}
}
