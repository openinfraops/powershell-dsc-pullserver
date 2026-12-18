package handlers

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	internalutils "github.com/openinfraops/powershell-dsc-pullserver/internal/utils"
	utils "github.com/openinfraops/powershell-dsc-pullserver/utils"
	"log"
	"net/http"
	"regexp"
	"strings"
)

// shouldCompileOnEnrollment reports whether a freshly-enrolled node should be
// compiled immediately at registration. A quarantined node (no tag — R3) is never
// served a configuration, so compiling it at enrollment is wasted PowerShell work
// and would pass the node-declared name to the compiler (R7); it is compiled on
// release instead (R16). A brand-new node carries no tag, so it is always
// quarantined — hence this is false — and the compile fires when the node is
// tagged (see releaseNodeAfterTagChange in agent_tags_api.go).
func shouldCompileOnEnrollment(database *sql.DB, agentId string) bool {
	return !db.IsAgentQuarantined(database, agentId)
}

// RegisterHandler handles the initial registration (POST /PSDSCPullServer.svc/Nodes)
func RegisterHandler(w http.ResponseWriter, r *http.Request) {
	// --- Check the DSC Authorization signature ---
	authHeader := r.Header.Get("Authorization")
	body, err := readBodyLimited(w, r, maxDSCRequestBody)
	if err != nil {
		return
	}
	// Load the config to get the registration key
	registrationKeyPlain := global.AppConfig.DSCPullServer.RegistrationKey
	if registrationKeyPlain == "" {
		logs.WriteLogFile(fmt.Sprintf("[REGISTER][CONFIG] registrationKey missing in config file, server stopped."))
		http.Error(w, "Server configuration error: registrationKey missing", http.StatusInternalServerError)
		return
	}
	xmsDate := r.Header.Get("x-ms-date")
	valid, _ := internalutils.ValidateDSCRegistrationKey(body, xmsDate, authHeader, registrationKeyPlain)
	if !valid {
		log.Print("[REGISTER][AUTH] invalid DSC registration signature")
		http.Error(w, "Unauthorized: invalid signature", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req map[string]interface{}
	_ = json.Unmarshal(body, &req) // Body can be empty on PUT
	// Extract the AgentId from the URL segment if present
	raw := r.PathValue("node")
	agentId := utils.ExtractAgentId(raw)
	if agentId == "" {
		agentId = generateAgentId()
	}

	// --- Insert into the database ---
	// Load the DB config
	database := db.Shared()
	driver := global.AppConfig.Database.Driver
	// Default persistence for NEW nodes (#87): a newly registered node is born
	// "persistent" when dsc_settings.default_persistent is true. The subsequent
	// re-registration of a persistent node is subject to the re-registration
	// policy (applyReregistrationPolicy).
	defaultPersistent := false
	var nameRegex *regexp.Regexp
	var nonPersistentNameRegex *regexp.Regexp
	if settings, sErr := db.GetDscSettings(database); sErr == nil {
		defaultPersistent = settings.DefaultPersistent
		// "Persistent" name rule (#2): a regex stored in
		// dsc_settings.persistent_name_regex marks as persistent any node whose name
		// matches. It only hardens. RE2 = linear time, no ReDoS.
		if settings.PersistentNameRegex != nil && strings.TrimSpace(*settings.PersistentNameRegex) != "" {
			if re, rErr := regexp.Compile(strings.TrimSpace(*settings.PersistentNameRegex)); rErr == nil {
				nameRegex = re
			} else {
				logs.WriteLogFile(fmt.Sprintf("[REGISTER][CONFIG] invalid persistent_name_regex %q ignored: %v", *settings.PersistentNameRegex, rErr))
			}
		}
		// "Non-persistent" name rule (#2): a regex stored in
		// dsc_settings.non_persistent_name_regex marks as NON-persistent any node
		// whose name matches. It only loosens. RE2 = linear time, no ReDoS.
		if settings.NonPersistentNameRegex != nil && strings.TrimSpace(*settings.NonPersistentNameRegex) != "" {
			if re, rErr := regexp.Compile(strings.TrimSpace(*settings.NonPersistentNameRegex)); rErr == nil {
				nonPersistentNameRegex = re
			} else {
				logs.WriteLogFile(fmt.Sprintf("[REGISTER][CONFIG] invalid non_persistent_name_regex %q ignored: %v", *settings.NonPersistentNameRegex, rErr))
			}
		}
	}
	var existingAgentCount int
	_ = database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, agentId).Scan(&existingAgentCount)
	isNewNode := existingAgentCount == 0
	// Insert or update the main agent row. We extract fields via comma-ok
	// assertions (never panic on a malformed payload or an empty body). Missing
	// fields take the zero value.
	agentInfo, _ := req["AgentInformation"].(map[string]interface{})
	nodeName, _ := agentInfo["NodeName"].(string)
	// EFFECTIVE default persistence for a new node: persistent if the global
	// default_persistent setting is true OR if its name matches the "persistent"
	// name rule (#2). The "non-persistent" name rule then wins: if the name also
	// matches it, the node is born NON-persistent. The persistent rule only
	// hardens (never un-marks), the non-persistent rule only loosens (never
	// marks as persistent).
	newNodePersistent := defaultPersistent
	if nameRegex != nil && nameRegex.MatchString(nodeName) {
		newNodePersistent = true
	}
	if nonPersistentNameRegex != nil && nonPersistentNameRegex.MatchString(nodeName) {
		newNodePersistent = false
	}
	lcmVersion, _ := agentInfo["LCMVersion"].(string)
	regInfo, _ := req["RegistrationInformation"].(map[string]interface{})
	certInfo, _ := regInfo["CertificateInformation"].(map[string]interface{})
	registrationType, _ := regInfo["RegistrationMessageType"].(string)
	// Values declared by the node in the payload (CertificateInformation). They
	// serve as a fallback when no certificate is presented at TLS (plain HTTP /
	// client validation disabled).
	declaredThumbprint, _ := certInfo["Thumbprint"].(string)
	// Normalize the thumbprint to lowercase: the database compares it without
	// LOWER() (index-friendly) and the DSC middleware query relies on it.
	declaredThumbprint = strings.ToLower(declaredThumbprint)
	declaredSubject, _ := certInfo["Subject"].(string)
	declaredIssuer, _ := certInfo["Issuer"].(string)
	declaredNotBefore, _ := certInfo["NotBefore"].(string)
	declaredNotAfter, _ := certInfo["NotAfter"].(string)

	// Source of truth: the certificate actually presented at TLS. We derive the
	// CURRENT certificate identity so certificate_thumbprint ==
	// sha1(certificate_der) == certificate_public_key (a single, consistent
	// source). We only fall back to the declared values when no certificate was
	// presented.
	thumbprint, subject, issuer, notbefore, notafter := declaredThumbprint, declaredSubject, declaredIssuer, declaredNotBefore, declaredNotAfter
	if ct, cs, ci, cnb, cna := clientCertInfo(r); ct != "" {
		thumbprint, subject, issuer, notbefore, notafter = ct, cs, ci, cnb, cna
	}

	// Public key of the client certificate presented at TLS (the CURRENT
	// certificate). Stored (nullable) for future per-node secret encryption — not
	// consumed today.
	pubKey, keyAlgo := clientPublicKeyInfo(r)
	// Full certificate (DER, base64) presented at TLS: it is the node's CURRENT
	// certificate. Stored (nullable) to let DSC encrypt the credentials in the
	// MOF (CertificateFile). However, during a certificate ROTATION the
	// certificate presented at TLS is the OLD one, so we do not store it here
	// (see certificate_rotation.go).
	certDER := clientCertificateDER(r)

	// Check whether NodeName exists with a TEMP AgentId
	var tempAgentId string
	err = database.QueryRow(`SELECT agent_id FROM agents WHERE node_name = ? AND agent_id LIKE 'TEMP-%' AND deleted_at IS NULL`, nodeName).Scan(&tempAgentId)
	// Before overwriting the identity (upsert / TEMP migration), we log identity
	// overwrites and name collisions: old/new thumbprint, IP, registration
	// policy, actor. The old thumbprint is read in its pre-modification state.
	ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
	detectAndAuditIdentityChange(database, driver, agentId, nodeName, thumbprint, registrationType, ip, isNewNode, tempAgentId)

	// Registration validation (roadmap item 1), per dsc_settings.registration_validation_mode:
	//   - strict (default): a malformed AgentId or an empty NodeName is REJECTED
	//     with 400 (the registration is not persisted).
	//   - lax: the registration is ACCEPTED but an observational audit entry
	//     (agent.register_validation) is written (v1.16 behavior).
	validationMode := "strict"
	if settings, sErr := db.GetDscSettings(database); sErr == nil && settings.RegistrationValidationMode != "" {
		validationMode = settings.RegistrationValidationMode
	}
	if rejected, msg := validateRegistrationFields(database, driver, agentId, nodeName, ip, validationMode); rejected {
		logs.WriteLogFile(fmt.Sprintf("[REGISTER][VALIDATION] REJECTED (mode=%s): %s", validationMode, msg))
		http.Error(w, "Bad request: "+msg, http.StatusBadRequest)
		return
	}

	// Observability for the re-registration policy (#87): capture, for EVERY
	// registration (new enrollment, re-registration, rejected) the incoming
	// envelope — source IP, RegistrationMessageType, thumbprint — so we can
	// correlate a real LCM that registers twice (ConfigurationRepositoryWeb +
	// ReportServerWeb) and confirm which fields actually differ between the two
	// calls. Kept deliberately verbose; use this [REREG][OBS] tag to tail the
	// trace.
	logs.WriteLogFile(fmt.Sprintf("[REREG][OBS] incoming registration: node_name=%s agent_id=%s ip=%s registration_type=%q thumbprint=%s is_new_node=%v temp_agent_id=%q",
		nodeName, agentId, ip, registrationType, thumbprint, isNewNode, tempAgentId))

	// Re-registration policy (#87): the verdict is computed BEFORE the upsert to
	// read the old thumbprint in its pre-modification state. A rejection stops
	// the registration; a move to 'pending_reregistration' blocks serving the
	// configuration until an admin approves it.
	//
	// For an ephemeral node re-registering under the same node_name with a new
	// agent_id (LCM state loss), the policy is applied to the existing ephemeral
	// row (the merge target): see mergeTargetID below.
	dec := applyReregistrationPolicy(database, driver, agentId, nodeName, thumbprint, ip, isNewNode, tempAgentId, registrationType)
	if dec.action == reregReject {
		logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] Rejected re-registration of node agent_id=%s node_name=%s (mode=%s)", agentId, nodeName, dec.mode))
		http.Error(w, "Forbidden: re-registration of this node is rejected by policy", http.StatusForbidden)
		return
	}

	// Ephemeral identity merge target. A non-persistent node that loses its LCM
	// state re-registers under the SAME node_name with a NEW agent_id: instead of
	// creating a duplicate, we merge the new identity into the existing ephemeral
	// row (same node_name, persistent=0). The agent_id and thumbprint are
	// replaced; the assigned tags/configurations are kept. A PERSISTENT node is
	// never merged: it cannot be converted to ephemeral by a registration
	// request.
	mergeTargetID := ""
	if isNewNode && tempAgentId == "" && strings.TrimSpace(nodeName) != "" {
		_ = database.QueryRow(`SELECT agent_id FROM agents WHERE node_name = ? AND agent_id != ? AND agent_id NOT LIKE 'TEMP-%' AND deleted_at IS NULL AND persistent = 0 ORDER BY registered_at DESC`, nodeName, agentId).Scan(&mergeTargetID)
	}
	if mergeTargetID != "" {
		// The policy applies to the existing ephemeral row, not to the new
		// agent_id (which is unknown: verdict not_applicable).
		dec = applyReregistrationPolicy(database, driver, mergeTargetID, nodeName, thumbprint, ip, false, "", registrationType)
		if dec.action == reregReject {
			logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] Rejected merged re-registration of ephemeral node agent_id=%s node_name=%s (mode=%s)", mergeTargetID, nodeName, dec.mode))
			http.Error(w, "Forbidden: re-registration of this node is rejected by policy", http.StatusForbidden)
			return
		}
	}

	// agentOK indicates whether the agent row actually exists in the database
	// after the upsert/migration/merge step. We only assign a configuration
	// (agent_configurations) if the agent exists, otherwise the INSERT would
	// violate the FOREIGN KEY (observed in production: "Failed to assign node
	// configuration" on MSSQL, orphan agent_id).
	agentOK := false
	if err == nil && tempAgentId != "" {
		// TEMP → real migration.
		// SQL Server forbids modifying the agents.agent_id PK when a child table
		// (agent_tags, agent_configurations, agent_ips) references it through a
		// FOREIGN KEY: an `UPDATE agents SET agent_id = ...` fails with a
		// constraint error (observed in production on MSSQL). We therefore insert a
		// new row with the real ID, re-attach the child rows, then delete the TEMP
		// row, all within a transaction.
		if migrateErr := replaceAgentIdentity(database, driver, tempAgentId, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, newNodePersistent); migrateErr != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Migration of TEMP agent %s to %s failed: %v", tempAgentId, agentId, migrateErr))
		} else {
			agentOK = true
		}
	} else if mergeTargetID != "" {
		// Ephemeral identity merge: replaces the old identity (agent_id +
		// thumbprint) with the new one while keeping tags/configs/ips/properties.
		mergeErr := replaceAgentIdentity(database, driver, mergeTargetID, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, false)
		if mergeErr != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Identity merge of ephemeral agent %s to %s failed: %v", mergeTargetID, agentId, mergeErr))
		} else {
			agentOK = true
			// Explicit audit of the identity merge.
			auditAgentIdentityMerge(database, driver, mergeTargetID, agentId, nodeName, thumbprint, ip)
			if dec.action == reregPending {
				// Approval mode (#87) applied to the ephemeral target.
				if stateErr := db.SetAgentState(database, driver, agentId, "pending_reregistration"); stateErr != nil {
					logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error setting pending_reregistration state: %v", stateErr))
				} else {
					logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] Ephemeral node agent_id=%s set to pending_reregistration (mode=approval)", agentId))
				}
			}
		}
	} else {
		// Upsert of the agent's main row (enrollment or re-registration /
		// certificate renewal).
		err = upsertAgent(database, driver, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, isNewNode, newNodePersistent)
		if err != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error upserting agent: %v", err))
		} else {
			agentOK = true
			if dec.action == reregPending {
				// Approval mode (#87): the re-registered persistent node moves to
				// awaiting approval. The configuration is no longer served until an
				// admin validates the re-registration.
				if stateErr := db.SetAgentState(database, driver, agentId, "pending_reregistration"); stateErr != nil {
					logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error setting pending_reregistration state: %v", stateErr))
				} else {
					logs.WriteLogFile(fmt.Sprintf("[REREGISTRATION] Persistent node agent_id=%s set to pending_reregistration (mode=approval)", agentId))
				}
			}
		}
	}

	// R3 — a freshly-enrolled node carries no tag, so it is quarantined: it must
	// not be served a configuration until an admin tags it or forces it into a
	// ring (with a justification). TEMP migrations and identity merges keep their
	// existing tags, so they are not forced into quarantine here (the monitor
	// recomputes membership periodically).
	if agentOK && isNewNode && tempAgentId == "" && mergeTargetID == "" {
		if qErr := db.SetAgentQuarantine(database, agentId, true); qErr != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error setting quarantine on new node: %v (agentId=%s)", qErr, agentId))
		} else {
			logs.WriteLogFile(fmt.Sprintf("[REGISTER][QUARANTINE] New node agent_id=%s has no tag and is quarantined", agentId))
		}
	}

	// Store the node's full certificate (DER) ADDITIVELY and separately from the
	// upsert: the row was just created/migrated/merged (agentOK == true). We do
	// not modify the existing INSERT/UPDATE queries so as not to break anything
	// (registration, merge, TEMP migration). The DER must only be stored when the
	// certificate presented at TLS is the current certificate (which is the case
	// here). Forced rotation, by contrast, does not provide the new DER (see
	// certificate_rotation.go).
	if agentOK && certDER != "" {
		if _, derErr := database.Exec(`UPDATE agents SET certificate_der = ? WHERE agent_id = ?`, certDER, agentId); derErr != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error storing agent certificate DER: %v (agentId=%s)", derErr, agentId))
		}
	}

	// Only replace config links when registration payload actually contains ConfigurationNames.
	extractedConfigNames := []string{}
	if agentOK {
		if configNames, ok := req["ConfigurationNames"]; ok {
			switch vv := configNames.(type) {
			case []interface{}:
				for _, n := range vv {
					if s, ok := n.(string); ok && s != "" {
						extractedConfigNames = append(extractedConfigNames, s)
					}
				}
			case string:
				if vv != "" {
					extractedConfigNames = append(extractedConfigNames, vv)
				}
			}
		}

		if len(extractedConfigNames) == 0 {
			logs.WriteLogFile(fmt.Sprintf("[INFO][REGISTER][DB] No ConfigurationNames provided, keeping existing links for agentId=%s", agentId))
		} else {
			// Only bump the config revision when the link set actually changes: a
			// re-registration that sends the same ConfigurationNames rewrites the
			// same rows, so it must not spuriously invalidate persisted gate
			// decisions (R10) and block already-open rings until the next tick.
			existing := map[string]bool{}
			if rows, qerr := database.Query(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, agentId); qerr == nil {
				for rows.Next() {
					var c string
					if rows.Scan(&c) == nil {
						existing[c] = true
					}
				}
				rows.Close()
			}
			changed := len(existing) != len(extractedConfigNames)
			if !changed {
				for _, c := range extractedConfigNames {
					if !existing[c] {
						changed = true
						break
					}
				}
			}
			// Rewrite the links and bump the config revision in ONE transaction
			// (R10). A write failure rolls back the whole change, so a config-set
			// change is never committed without an invalidating bump, and the bump
			// is never applied to a link set the monitor has not yet seen (the bump
			// runs after the writes).
			rewriteErr := db.BumpConfigRevisionWith(database, changed, func(tx *sql.Tx) error {
				if _, err := tx.Exec(`DELETE FROM agent_configurations WHERE agent_id = ?`, agentId); err != nil {
					return err
				}
				for _, configName := range extractedConfigNames {
					if driver == "sqlite" {
						if _, err := tx.Exec(`INSERT OR REPLACE INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, configName); err != nil {
							return err
						}
					} else {
						if _, err := tx.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?) INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, configName, agentId, configName); err != nil {
							return err
						}
					}
				}
				return nil
			})
			if rewriteErr != nil {
				logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][DB] Error rewriting configurations (rolled back): %v (agentId=%s)", rewriteErr, agentId))
			}
		}
	}
	if agentOK && isNewNode && mergeTargetID == "" && len(extractedConfigNames) == 0 {
		// Bind the new node to its configuration and bump the config revision in
		// ONE transaction (R10): a write failure rolls back both, so a config-set
		// change is never committed without an invalidating bump.
		assignErr := db.BumpConfigRevisionWith(database, true, func(tx *sql.Tx) error {
			if driver == "sqlite" {
				_, err := tx.Exec(`INSERT OR REPLACE INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, nodeName)
				return err
			}
			_, err := tx.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?) INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentId, nodeName, agentId, nodeName)
			return err
		})
		if assignErr != nil {
			logs.WriteLogFile(fmt.Sprintf("[ERROR][REGISTER][CONFIG] Failed to assign node configuration %s: %v", nodeName, assignErr))
		}
	}
	if agentOK && isNewNode && tempAgentId == "" && shouldCompileOnEnrollment(database, agentId) {
		triggerNodeRecompileAsync(agentId, nodeName)
	}

	// Audit the actual enrollment / re-registration (gap #2 of #95): the node
	// actions are otherwise only recorded as log lines. The identity
	// overwrite/collision/merge and re-registration policy events are audited
	// separately by detectAndAuditIdentityChange.
	if agentOK {
		if isNewNode {
			_ = db.InsertAudit(database, driver, nodeActor(agentId), "agent.register", "agent",
				fmt.Sprintf("Node enrollment: agent_id=%s node_name=%s registration_type=%s", agentId, nodeName, registrationType), ip)
			logs.WriteLogFile(fmt.Sprintf("[INFO][REGISTER][SUCCESS] Node enrolled: agent_id=%s node_name=%s registration_type=%s", agentId, nodeName, registrationType))
		} else {
			_ = db.InsertAudit(database, driver, nodeActor(agentId), "agent.register", "agent",
				fmt.Sprintf("Node re-registration (certificate renewal): agent_id=%s node_name=%s registration_type=%s thumbprint=%s", agentId, nodeName, registrationType, thumbprint), ip)
			logs.WriteLogFile(fmt.Sprintf("[INFO][REGISTER][SUCCESS] Node re-registered (certificate renewal): agent_id=%s node_name=%s registration_type=%s thumbprint=%s", agentId, nodeName, registrationType, thumbprint))
		}
	}

	resp := schema.RegisterResponse{AgentId: agentId}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ProtocolVersion", "2.0")
	_ = json.NewEncoder(w).Encode(resp)
}

// upsertAgent inserts or updates the agent's main row depending on whether it is
// a new registration (enrollment) or a re-registration (e.g. certificate renewal
// of the node).
//
//   - New agent: insertion, with state='pending_apply'.
//   - Already-registered agent: update of the node and certificate fields
//     (thumbprint, subject, issuer, notbefore, notafter) WITHOUT overwriting
//     registered_at, last_communication, has_error_last_report, needs_recompile,
//     state or deleted_at. This is what allows certificate renewal.
func upsertAgent(database *sql.DB, driver, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo string, isNewNode, persistent bool) error {
	if isNewNode {
		// A new node is born "persistent" according to the global
		// dsc_settings.default_persistent setting and/or the "persistent" name rule
		// (#2/#87). The subsequent re-registration of a persistent node will be
		// subject to the re-registration policy.
		persistentVal := 0
		if persistent {
			persistentVal = 1
		}
		if driver == "sqlite" {
			_, err := database.Exec(`INSERT OR REPLACE INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal, "pending_apply")
			return err
		}
		_, err := database.Exec(`IF NOT EXISTS (SELECT 1 FROM agents WHERE agent_id = ?) INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, registered_at, last_communication, state, has_error_last_report) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE(), GETUTCDATE(), 'pending_apply', 0)`,
			agentId, agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal)
		return err
	}
	// Re-registration: update (the certificate renewal completes here). We also
	// clear force_cert_rotation=0: the node presented a new certificate (the
	// "ASAP" renewal requested by an admin is satisfied).
	//
	// Detect whether the certificate is actually being replaced (thumbprint
	// changed): the configuration compiler encrypts the credentials embedded in
	// the node's MOF with the node's current certificate, so after a replacement
	// the previously-compiled MOF is stale and the node must be recompiled.
	// needs_recompile is preserved when the certificate is unchanged (a
	// re-registration that re-sends the same certificate / refreshes metadata).
	var oldThumb string
	_ = database.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, agentId).Scan(&oldThumb)
	certChanged := 0
	if certificateReplaced(oldThumb, thumbprint) {
		certChanged = 1
	}
	_, err := database.Exec(`UPDATE agents SET node_name=?, lcm_version=?, registration_type=?, certificate_thumbprint=?, certificate_subject=?, certificate_issuer=?, certificate_notbefore=?, certificate_notafter=?, certificate_public_key=COALESCE(NULLIF(?, ''), certificate_public_key), certificate_key_algorithm=COALESCE(NULLIF(?, ''), certificate_key_algorithm), force_cert_rotation=0, needs_recompile = CASE WHEN ? = 1 THEN 1 ELSE needs_recompile END WHERE agent_id=?`,
		nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, certChanged, agentId)
	return err
}

// replaceAgentIdentity replaces an existing agent's identity (oldAgentID) with
// a new identity (newAgentID) after an authenticated registration. MSSQL refuses
// to modify the agents.agent_id PK referenced by the child tables, hence the
// insertion of a new row followed by the re-attribution of the children
// (agent_tags, agent_configurations, agent_ips, node_properties) and the
// deletion of the old row, all within a transaction.
//
// Two use cases:
//   - TEMP-* → real ID migration (pre-enrollment that registers).
//   - Ephemeral identity merge: a non-persistent node that loses its LCM state
//     and re-registers under the same node_name with a new agent_id. The new
//     identity replaces the old one (agent_id + thumbprint) while the assigned
//     tags / configurations are kept.
//
// `persistent` is the value to apply to the new row: for a TEMP migration it is
// the computed default (newNodePersistent), for an ephemeral merge it is false
// (the non-persistent nature of the node is preserved).
func replaceAgentIdentity(database *sql.DB, driver, oldAgentID, newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo string, persistent bool) error {
	tx, err := database.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// The new row carries the requested persistence: for a TEMP migration it is
	// the computed default (newNodePersistent); for an ephemeral merge it is
	// false, to preserve the node's non-persistent nature (#2/#87).
	persistentVal := 0
	if persistent {
		persistentVal = 1
	}
	if driver == "sqlite" {
		_, err = tx.Exec(`INSERT OR REPLACE INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal, "pending_apply")
	} else {
		_, err = tx.Exec(`IF NOT EXISTS (SELECT 1 FROM agents WHERE agent_id = ?) INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, registered_at, last_communication, state, has_error_last_report) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE(), GETUTCDATE(), 'pending_apply', 0)`,
			newAgentID, newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal)
	}
	if err != nil {
		return fmt.Errorf("insert new agent %s: %w", newAgentID, err)
	}

	for _, q := range []string{
		`UPDATE agent_tags SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE agent_configurations SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE agent_ips SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE node_properties SET node_id = ? WHERE node_id = ?`,
	} {
		if _, err := tx.Exec(q, newAgentID, oldAgentID); err != nil {
			return fmt.Errorf("reattach children from %s to %s: %w", oldAgentID, newAgentID, err)
		}
	}

	if _, err := tx.Exec(`DELETE FROM agents WHERE agent_id = ?`, oldAgentID); err != nil {
		return fmt.Errorf("delete replaced agent %s: %w", oldAgentID, err)
	}
	return tx.Commit()
}

func generateAgentId() string {
	return randomHex(8) + "-" + randomHex(4) + "-" + randomHex(4) + "-" + randomHex(4) + "-" + randomHex(12)
}

// isValidGUID reports whether s is a well-formed GUID (RFC 4122 UUID), accepting
// the wire shapes the MS-DSCPM spec shows for the AgentId:
//   - the canonical dashed form (8-4-4-4-12): 34C8104D-F7BA-4672-8226-0809B0A3BEC3
//     (§2.2.2.6 header example);
//   - the braced dashed form: {34C8104D-F7BA-4672-8226-0809B0A3BEC3} (§2.2.3.4 URI
//     example — the registration URI is Nodes(AgentId='<AgentID>') with
//     AgentID = UUID per §3.9);
//   - the compact 32-hex no-dash form.
//
// It deliberately normalizes (strips -, {, }) and checks for exactly 32 hex
// characters, so a spec-compliant GUID is never flagged by the soft registration
// validation — only genuinely non-GUID values are.
func isValidGUID(s string) bool {
	hex := strings.NewReplacer("-", "", "{", "", "}", "").Replace(strings.TrimSpace(s))
	if len(hex) != 32 {
		return false
	}
	for _, c := range hex {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// validateRegistrationFields enforces the AgentId/NodeName registration
// validation policy (roadmap item 1) according to
// dsc_settings.registration_validation_mode:
//
//   - "strict": a non-empty malformed AgentId or an empty/whitespace NodeName is
//     REJECTED. Returns (true, reason). No registration is persisted.
//   - "lax": the registration is accepted but an observational audit entry
//     (agent.register_validation) and a server log line are written (v1.16
//     behavior). Returns (false, "").
//
// Per the MS-DSCPM schema, AgentId is a GUID (free-form if absent → generated)
// and AgentInformation.NodeName is nullable, so an EMPTY agentId is not
// flagged: only a non-empty malformed value is. No security notification is
// generated: the action is deliberately NOT in the sensitive set that
// maybeGenerateSecurityNotification materializes (audited only, never escalated
// to the notification tray).
func validateRegistrationFields(database *sql.DB, driver, agentId, nodeName, ip, mode string) (bool, string) {
	if mode != "strict" {
		// lax: soft, observational audit only.
		if database == nil {
			return false, ""
		}
		actor := nodeActor(agentId)
		if agentId != "" && !isValidGUID(agentId) {
			details := fmt.Sprintf("AgentId is not a valid GUID (accepted, lax validation): agent_id=%s node_name=%s", agentId, nodeName)
			_ = db.InsertAudit(database, driver, actor, "agent.register_validation", "agent", details, ip)
			logs.WriteLogFile(fmt.Sprintf("[REGISTER][VALIDATION] WARNING %s", details))
		}
		if strings.TrimSpace(nodeName) == "" {
			details := fmt.Sprintf("NodeName is empty/whitespace (accepted, lax validation): agent_id=%s", agentId)
			_ = db.InsertAudit(database, driver, actor, "agent.register_validation", "agent", details, ip)
			logs.WriteLogFile(fmt.Sprintf("[REGISTER][VALIDATION] WARNING %s", details))
		}
		return false, ""
	}

	// strict: reject a malformed (non-empty) AgentId or an empty NodeName.
	if agentId != "" && !isValidGUID(agentId) {
		return true, fmt.Sprintf("AgentId is not a valid GUID: %s", agentId)
	}
	if strings.TrimSpace(nodeName) == "" {
		return true, "NodeName is empty/whitespace"
	}
	return false, ""
}

// randomHex generates n hexadecimal characters via crypto/rand (a
// cryptographically secure source, unlike the deprecated math/rand).
func randomHex(n int) string {
	const letters = "0123456789ABCDEF"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand should practically never fail. If it does, we fall back to a
		// deterministic pattern so registration is not blocked (the agent_id is not
		// secret).
		for i := range b {
			b[i] = byte(i*7 + 3)
		}
	}
	for i := range b {
		b[i] = letters[b[i]&0x0F]
	}
	return string(b)
}
