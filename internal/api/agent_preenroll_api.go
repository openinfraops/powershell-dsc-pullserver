package api

import (
	"crypto/sha1"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// ptr returns a pointer to a string (utility)
func ptr(s string) *string { return &s }

// purgeTrashedPreEnrollment deletes the previous pre-enrolment of a node when it is in the
// trash. The new one has the same agent_id: it would stay in the trash, and the node would
// register without its tags. It never registered, so there is no history to keep. It writes
// a response and returns false on an error.
func purgeTrashedPreEnrollment(w http.ResponseWriter, r *http.Request, database *sql.DB, tempAgentID, nodeName string) bool {
	driver := config.Current.Database.Driver
	purged, err := store.PurgeAgent(database, driver, tempAgentID)
	if err != nil {
		internalError(w, r, "pre-enrolment: purge the previous one", err)
		return false
	}
	if purged {
		_ = store.InsertAudit(database, driver, currentUserEmail(r, database), "purge", "agent",
			"Purged from the trash by a new pre-enrolment: "+tempAgentID+" ("+nodeName+")", auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
	}
	return true
}

// preEnrolTag is a tag given with a pre-enrolment.
type preEnrolTag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// refusePreEnrolmentOfActiveNode refuses the name of a node that is active: a machine that
// registers with the pre-enrolment would take its place. It writes a response and returns
// true when the request must stop.
func refusePreEnrolmentOfActiveNode(w http.ResponseWriter, r *http.Request, database *sql.DB, nodeName string) bool {
	active, err := store.HasActiveNode(database, nodeName)
	if err != nil {
		internalError(w, r, "pre-enrolment: look for an active node", err)
		return true
	}
	if active {
		http.Error(w, "An active node already has this name. To enrol another machine with it, move the node to the trash first.", http.StatusConflict)
	}
	return active
}

// PreEnrollAgentHandler allows pre-registration of an agent with only NodeName
func PreEnrollAgentHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		// Pre-enrollment can supply tags (incl. environment), so it is a
		// privileged operation reserved to admins. Enforcement lives in the API
		// itself (not only the UI): the route is wrapped by adminOnly and we also
		// check auth.IsAdmin here as a defensive backstop.
		database := dbConn
		if !auth.IsAdmin(r, database) {
			http.Error(w, "Forbidden: admin only", http.StatusForbidden)
			return
		}
		var req struct {
			NodeName       string        `json:"node_name"`
			ConfirmOverlap bool          `json:"confirm_overlap"`
			Tags           []preEnrolTag `json:"tags"`
		}
		err := json.NewDecoder(r.Body).Decode(&req)
		if req.NodeName = strings.TrimSpace(req.NodeName); err != nil || req.NodeName == "" {
			http.Error(w, "Invalid or missing node_name", http.StatusBadRequest)
			return
		}
		if refusePreEnrolmentOfActiveNode(w, r, database, req.NodeName) {
			return
		}
		// SEC2/F31 — a pre-enrollment whose tags make the node match rules of two
		// rings is refused (409) unless the operator confirms the overlap. Check
		// BEFORE the agent row is written so a refusal leaves nothing behind.
		tagMap := map[string][]string{}
		for _, t := range req.Tags {
			if t.Key == "" || t.Value == "" {
				continue
			}
			tagMap[t.Key] = append(tagMap[t.Key], t.Value)
		}
		if !assertTagOverlapAllowed(w, database, req.NodeName, tagMap, req.ConfirmOverlap) {
			return
		}
		// Generate a temporary AgentId (SHA1 of NodeName + 'TEMP')
		h := sha1.New()
		h.Write([]byte(req.NodeName + "TEMP"))
		tempAgentId := fmt.Sprintf("TEMP-%x", h.Sum(nil)[:8])

		if !purgeTrashedPreEnrollment(w, r, database, tempAgentId, req.NodeName) {
			return
		}

		// Insert agent (ignore if already exists), compatible SQLite/MSSQL
		driver := config.Current.Database.Driver
		if driver == "sqlite" {
			_, err = database.Exec(`INSERT OR IGNORE INTO agents (agent_id, node_name, last_communication, state) VALUES (?, ?, ?, ?)`, tempAgentId, req.NodeName, "0000-00-01 00:00:00", "waiting_for_registration")
		} else if store.IsMSSQL(driver) {
			// MSSQL: insert with the minimum valid date
			_, err = database.Exec(`IF NOT EXISTS (SELECT 1 FROM agents WHERE agent_id = ?) INSERT INTO agents (agent_id, node_name, last_communication, state) VALUES (?, ?, ?, ?)`, tempAgentId, tempAgentId, req.NodeName, "1753-01-01 00:00:00", "waiting_for_registration")
		} else {
			// generic fallback
			_, err = database.Exec(`INSERT INTO agents (agent_id, node_name) VALUES (?, ?)`, tempAgentId, req.NodeName)
		}
		if err != nil {
			slog.Error(fmt.Sprintf("[API][DB] Error inserting agent: %v", err))
			logs.Errorf("[API][PRE-ENROLL] Error inserting agent: %v (NodeName=%s)", err, req.NodeName)
			http.Error(w, "DB insert error", http.StatusInternalServerError)
			return
		}

		logs.Infof("[API][PRE-ENROLL] Agent pre-enrolled: NodeName=%s, AgentId=%s", req.NodeName, tempAgentId)

		// Applies the tags supplied at pre-enrollment (the initial compile needs them).
		for _, tag := range req.Tags {
			if tag.Key == "" || tag.Value == "" {
				continue
			}
			if err := store.SetAgentTag(database, config.Current.Database.Driver, tempAgentId, tag.Key, tag.Value); err != nil {
				logs.Errorf("[API][PRE-ENROLL] Error applying tag %s=%s: %v", tag.Key, tag.Value, err)
			}
		}

		// Audit pre-enroll (actor + source IP) and list the tags that were
		// applied at enrollment, with emphasis on the environment tag.
		driverName := config.Current.Database.Driver
		actor := currentUserEmail(r, database)
		ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
		var tagSummary []string
		for _, tag := range req.Tags {
			if tag.Key == "" || tag.Value == "" {
				continue
			}
			tagSummary = append(tagSummary, tag.Key+"="+tag.Value)
		}
		details := "Pre-enrolled agent: " + tempAgentId + " (" + req.NodeName + ")"
		if len(tagSummary) > 0 {
			details += " tags=[" + strings.Join(tagSummary, ", ") + "]"
		}
		_ = store.InsertAudit(database, driverName, actor, "preenroll", "agent", details, ip)
		if req.ConfirmOverlap {
			_ = store.InsertAudit(database, driverName, actor, "tag.overlap.confirm", "agent",
				fmt.Sprintf("Admin confirmed an overlapping pre-enrollment tag set for %s (%s)", tempAgentId, req.NodeName), ip)
		}

		// Initial compilation: async (the node will only register much later),
		// the config will be ready before the agent's first pull.
		dsc.TriggerNodeRecompileAsync(database, tempAgentId, req.NodeName)

		agent := schema.Agent{
			AgentId:           tempAgentId,
			NodeName:          req.NodeName,
			LastCommunication: "0000-00-01 00:00:00",
			State:             ptr("waiting_for_registration"),
		}
		if err := database.QueryRow(`SELECT internal_dsc_id FROM agents WHERE agent_id = ?`, tempAgentId).Scan(&agent.InternalDscID); err != nil {
			logs.Errorf("[API][PRE-ENROLL] Reading the internal id of %s: %v", tempAgentId, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(agent)
	}
}
