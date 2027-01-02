package dsc

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
)

// shouldCompileOnEnrollment reports whether a freshly-enrolled node should be
// compiled immediately at registration. A quarantined node (no tag â€” R3) is never
// served a configuration, so compiling it at enrollment is wasted PowerShell work
// and would pass the node-declared name to the compiler (R7); it is compiled on
// release instead (R16). A brand-new node carries no tag, so it is always
// quarantined â€” hence this is false â€” and the compile fires when the node is
// tagged (see releaseNodeAfterTagChange in agent_tags_api.go).
func shouldCompileOnEnrollment(database *sql.DB, agentId string) bool {
	// Fail closed (F9): if the node's quarantine state cannot be resolved, we do
	// not compile it on enrollment. A quarantined node is never served a config,
	// and an unknown state must not be treated as "served".
	q, err := store.AgentQuarantineState(database, agentId)
	if err != nil {
		logs.Errorf("[REGISTER] Failed to resolve quarantine state for agentId=%q: %v", agentId, err)
		return false
	}
	return !q
}

// registerFlow carries the request-derived state of a single registration so the
// handler body can be decomposed into focused steps without threading a dozen
// parameters. Every step preserves the exact statements and ordering of the
// original handler (F23: pure extraction, no logic change).
type registerFlow struct {
	w                      http.ResponseWriter
	r                      *http.Request
	database               *sql.DB
	driver                 string
	ip                     string
	body                   []byte
	req                    map[string]interface{}
	agentId                string
	nodeName               string
	lcmVersion             string
	registrationType       string
	thumbprint             string
	subject                string
	issuer                 string
	notbefore              string
	notafter               string
	pubKey                 string
	keyAlgo                string
	certDER                string
	tempAgentId            string
	tempQueryErr           error
	fromTrash              bool   // the node is in the trash, and its name is pre-enrolled again
	trashedPreEnrolment    string // the pre-enrolment that waits for it, "" when another node is active
	trashedName            string // name of the node in the trash
	isNewNode              bool
	newNodePersistent      bool
	defaultPersistent      bool
	nameRegex              *regexp.Regexp
	nonPersistentNameRegex *regexp.Regexp
	dec                    ReregDecision
	mergeTargetID          string
	agentOK                bool
}

// readRequest reads the body, validates the DSC authorization signature and the
// HTTP method, then extracts the raw agent id. It writes a response and returns
// false when the request must be rejected.
func (f *registerFlow) readRequest() bool {
	authHeader := f.r.Header.Get("Authorization")
	body, err := readBodyLimited(f.w, f.r, maxDSCRequestBody)
	if err != nil {
		return false
	}
	// Load the config to get the registration key
	registrationKeyPlain := config.Current.DSCPullServer.RegistrationKey
	if registrationKeyPlain == "" {
		logs.Errorf("[REGISTER][CONFIG] registrationKey missing in config file, server stopped.")
		http.Error(f.w, "Server configuration error: registrationKey missing", http.StatusInternalServerError)
		return false
	}
	xmsDate := f.r.Header.Get("x-ms-date")
	valid, _ := utils.ValidateDSCRegistrationKey(body, xmsDate, authHeader, registrationKeyPlain)
	if !valid {
		slog.Warn("[REGISTER][AUTH] invalid DSC registration signature")
		http.Error(f.w, "Unauthorized: invalid signature", http.StatusUnauthorized)
		return false
	}
	if f.r.Method != http.MethodPost && f.r.Method != http.MethodPut {
		http.Error(f.w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return false
	}
	f.body = body
	var req map[string]interface{}
	_ = json.Unmarshal(body, &req) // Body can be empty on PUT
	f.req = req
	raw := f.r.PathValue("node")
	f.agentId = utils.ExtractAgentId(raw)
	if f.agentId == "" {
		f.agentId = generateAgentId()
	}
	return true
}

// loadPersistencePolicy reads the persistent / non-persistent name rules from
// dsc_settings. It only hardens/loosens; a settings read error is ignored.
func (f *registerFlow) loadPersistencePolicy() {
	var nameRegex, nonPersistentNameRegex *regexp.Regexp
	defaultPersistent := false
	if settings, sErr := store.GetDscSettings(f.database); sErr == nil {
		defaultPersistent = settings.DefaultPersistent
		// "Persistent" name rule: a regex stored in
		// dsc_settings.persistent_name_regex marks as persistent any node whose name
		// matches. It only hardens. RE2 = linear time, no ReDoS.
		if settings.PersistentNameRegex != nil && strings.TrimSpace(*settings.PersistentNameRegex) != "" {
			if re, rErr := regexp.Compile(strings.TrimSpace(*settings.PersistentNameRegex)); rErr == nil {
				nameRegex = re
			} else {
				logs.Warnf("[REGISTER][CONFIG] invalid persistent_name_regex %q ignored: %v", *settings.PersistentNameRegex, rErr)
			}
		}
		// "Non-persistent" name rule: a regex stored in
		// dsc_settings.non_persistent_name_regex marks as NON-persistent any node
		// whose name matches. It only loosens. RE2 = linear time, no ReDoS.
		if settings.NonPersistentNameRegex != nil && strings.TrimSpace(*settings.NonPersistentNameRegex) != "" {
			if re, rErr := regexp.Compile(strings.TrimSpace(*settings.NonPersistentNameRegex)); rErr == nil {
				nonPersistentNameRegex = re
			} else {
				logs.Warnf("[REGISTER][CONFIG] invalid non_persistent_name_regex %q ignored: %v", *settings.NonPersistentNameRegex, rErr)
			}
		}
	}
	f.nameRegex = nameRegex
	f.nonPersistentNameRegex = nonPersistentNameRegex
	f.defaultPersistent = defaultPersistent
}

// resolveRegistration determines whether the node already exists, extracts the
// declared and TLS-presented certificate identity, resolves the effective
// persistence for a new node, looks up a TEMP migration candidate and audits the
// identity change. It writes a response and returns false on a fail-closed DB
// error.
func (f *registerFlow) resolveRegistration() bool {
	var existingAgentCount int
	// OPT3/F20: a DB error on this registration path is fail-closed (500), not a
	// silent "count=0" that would create a duplicate node.
	if _, err := store.QueryOptional(f.database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, f.agentId), &existingAgentCount); err != nil {
		logs.Errorf("[REGISTER] Error checking existing agent agentId=%q: %v", f.agentId, err)
		http.Error(f.w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	f.isNewNode = existingAgentCount == 0

	req := f.req
	// Insert or update the main agent row. We extract fields via comma-ok
	// assertions (never panic on a malformed payload or an empty body). Missing
	// fields take the zero value.
	agentInfo, _ := req["AgentInformation"].(map[string]interface{})
	f.nodeName, _ = agentInfo["NodeName"].(string)
	// EFFECTIVE default persistence for a new node: persistent if the global
	// default_persistent setting is true OR if its name matches the "persistent"
	// name rule. The "non-persistent" name rule then wins: if the name also
	// matches it, the node is born NON-persistent. The persistent rule only
	// hardens (never un-marks), the non-persistent rule only loosens (never
	// marks as persistent).
	newNodePersistent := f.defaultPersistent
	if f.nameRegex != nil && f.nameRegex.MatchString(f.nodeName) {
		newNodePersistent = true
	}
	if f.nonPersistentNameRegex != nil && f.nonPersistentNameRegex.MatchString(f.nodeName) {
		newNodePersistent = false
	}
	f.newNodePersistent = newNodePersistent
	f.lcmVersion, _ = agentInfo["LCMVersion"].(string)
	regInfo, _ := req["RegistrationInformation"].(map[string]interface{})
	certInfo, _ := regInfo["CertificateInformation"].(map[string]interface{})
	f.registrationType, _ = regInfo["RegistrationMessageType"].(string)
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
	if ct, cs, ci, cnb, cna := clientCertInfo(f.r); ct != "" {
		thumbprint, subject, issuer, notbefore, notafter = ct, cs, ci, cnb, cna
	}
	f.thumbprint, f.subject, f.issuer, f.notbefore, f.notafter = thumbprint, subject, issuer, notbefore, notafter

	// Public key of the client certificate presented at TLS (the CURRENT
	// certificate). Stored (nullable) for future per-node secret encryption â€” not
	// consumed today.
	f.pubKey, f.keyAlgo = clientPublicKeyInfo(f.r)
	// Full certificate (DER, base64) presented at TLS: it is the node's CURRENT
	// certificate. Stored (nullable) to let DSC encrypt the credentials in the
	// MOF (CertificateFile). However, during a certificate ROTATION the
	// certificate presented at TLS is the OLD one, so we do not store it here
	// (see certificate_rotation.go).
	f.certDER = clientCertificateDER(f.r)

	// Check whether NodeName exists with a TEMP AgentId
	tempAgentId, err := findPreEnrolment(f.database, f.nodeName)
	if !f.findTrashedPreEnrolment(tempAgentId, err) {
		return false
	}
	if errors.Is(err, store.ErrPreEnrolmentIgnored) && f.isNewNode {
		logs.Warnf("[REGISTER] agent_id=%s node_name=%s: the pre-enrolment of this name is ignored, because another node is active with it. The re-registration policy decides", f.agentId, logs.SanitizeLogMessage(f.nodeName))
	}
	if !f.isNewNode {
		// A pre-enrolled entry waits for a node that is not known yet, or that is in the
		// trash (see reenrolFromTrash).
		tempAgentId = ""
	}
	f.tempAgentId = tempAgentId
	f.tempQueryErr = err
	return true
}

// validateRegistration enforces the registration validation mode and writes the
// observational / rejection audit. It writes a response and returns false when
// the registration is rejected.
func (f *registerFlow) validateRegistration() bool {
	// Registration validation (roadmap item 1), per dsc_settings.registration_validation_mode:
	//   - strict (default): a malformed AgentId or an empty NodeName is REJECTED
	//     with 400 (the registration is not persisted).
	//   - lax: the registration is ACCEPTED but an observational audit entry
	//     (agent.register_validation) is written (v1.16 behavior).
	validationMode := "strict"
	if settings, sErr := store.GetDscSettings(f.database); sErr == nil && settings.RegistrationValidationMode != "" {
		validationMode = settings.RegistrationValidationMode
	}
	if rejected, msg := validateRegistrationFields(f.database, f.driver, f.agentId, f.nodeName, f.ip, validationMode); rejected {
		logs.Warnf("[REGISTER][VALIDATION] REJECTED (mode=%s): %s", validationMode, msg)
		// SEC2/F5: a strict rejection is audited so an operator can see why a
		// node was refused (unsafe name / malformed GUID / empty name).
		if f.database != nil {
			_ = store.InsertAudit(f.database, f.driver, NodeActor(f.agentId), "agent.register_validation", "agent", msg, f.ip)
		}
		http.Error(f.w, "Bad request: "+msg, http.StatusBadRequest)
		return false
	}
	// Observability for the re-registration policy: capture, for EVERY
	// registration (new enrollment, re-registration, rejected) the incoming
	// envelope â€” source IP, RegistrationMessageType, thumbprint â€” so we can
	// correlate a real LCM that registers twice (ConfigurationRepositoryWeb +
	// ReportServerWeb) and confirm which fields actually differ between the two
	// calls. Kept deliberately verbose; use this [REREG][OBS] tag to tail the
	// trace.
	logs.Infof("[REREG][OBS] incoming registration: node_name=%s agent_id=%s ip=%s registration_type=%q thumbprint=%s is_new_node=%v temp_agent_id=%q",
		f.nodeName, f.agentId, f.ip, f.registrationType, f.thumbprint, f.isNewNode, f.tempAgentId)
	return true
}

// applyReregistrationPolicy computes the re-registration verdict and the
// ephemeral merge target. It writes a response and returns false when the
// registration is rejected by policy.
func (f *registerFlow) applyReregistrationPolicy() bool {
	if f.fromTrash {
		return f.reenrolFromTrash()
	}
	// Re-registration policy: the verdict is computed BEFORE the upsert to
	// read the old thumbprint in its pre-modification state. A rejection stops
	// the registration; a move to 'pending_reregistration' blocks serving the
	// configuration until an admin approves it.
	//
	// For an ephemeral node re-registering under the same node_name with a new
	// agent_id (LCM state loss), the policy is applied to the existing ephemeral
	// row (the merge target): see mergeTargetID below.
	dec := ApplyReregistrationPolicy(f.database, f.driver, f.agentId, f.nodeName, f.thumbprint, f.ip, f.isNewNode, f.registrationType)
	if dec.Action == ReregError {
		http.Error(f.w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	if dec.Action == ReregReject {
		logs.Warnf("[REREGISTRATION] Rejected re-registration of node agent_id=%s node_name=%s (mode=%s)", f.agentId, f.nodeName, dec.Mode)
		http.Error(f.w, "Forbidden: re-registration of this node is rejected by policy", http.StatusForbidden)
		return false
	}

	// One live node per name. When another node already holds the name, the
	// registration claims that node's identity, so that node's policy decides:
	//   - a new agent_id replaces the holder (same tags, ring and configurations),
	//     as after the loss of the LCM state;
	//   - an existing node cannot take the name of another one.
	// A pre-enrolled entry of that name is the administrator's consent.
	mergeTargetID := ""
	if f.tempAgentId == "" && strings.TrimSpace(f.nodeName) != "" {
		holder, qerr := f.nameHolder()
		if qerr != nil {
			logs.Errorf("[REGISTER] Error looking up the holder of node_name=%q: %v", f.nodeName, qerr)
			http.Error(f.w, "Internal server error", http.StatusInternalServerError)
			return false
		}
		if holder != "" && !f.isNewNode {
			auditReregistration(f.database, f.driver, f.agentId, f.nodeName, dec.OldThumb, f.thumbprint, "", f.registrationType, f.ip, "name_taken", "denied")
			http.Error(f.w, "Forbidden: another node already has this name", http.StatusForbidden)
			return false
		}
		mergeTargetID = holder
	}
	if mergeTargetID != "" {
		dec = ApplyReregistrationPolicy(f.database, f.driver, mergeTargetID, f.nodeName, f.thumbprint, f.ip, false, f.registrationType)
		if dec.Action == ReregError {
			http.Error(f.w, "Internal server error", http.StatusInternalServerError)
			return false
		}
		if dec.Action == ReregReject {
			logs.Warnf("[REREGISTRATION] Rejected registration of agent_id=%s under the name of node agent_id=%s node_name=%s (mode=%s)", f.agentId, mergeTargetID, f.nodeName, dec.Mode)
			http.Error(f.w, "Forbidden: re-registration of this node is rejected by policy", http.StatusForbidden)
			return false
		}
	}
	if dec.Action != ReregPending {
		// The identity is about to change: record the overwrite, with the old
		// thumbprint still in place.
		DetectAndAuditIdentityChange(f.database, f.driver, f.agentId, f.nodeName, f.thumbprint, f.registrationType, f.ip, f.isNewNode, f.tempAgentId)
	}
	f.mergeTargetID = mergeTargetID
	f.dec = dec
	return true
}

// nameHolder returns the live node that already has the name presented, or "". An
// existing node that keeps its own name holds it legitimately, even if an older
// database has several nodes of that name.
func (f *registerFlow) nameHolder() (string, error) {
	if !f.isNewNode {
		var current string
		if _, err := store.QueryOptional(f.database.QueryRow(`SELECT COALESCE(node_name, '') FROM agents WHERE agent_id = ?`, f.agentId), &current); err != nil {
			return "", err
		}
		if strings.EqualFold(strings.TrimSpace(current), strings.TrimSpace(f.nodeName)) {
			return "", nil
		}
	}
	// Several holders: the strictest policy decides.
	var holder string
	_, err := store.QueryOptional(f.database.QueryRow(`SELECT agent_id FROM agents WHERE LOWER(node_name) = LOWER(?) AND agent_id != ? AND agent_id NOT LIKE 'TEMP-%' AND deleted_at IS NULL ORDER BY persistent DESC, registered_at DESC`, f.nodeName, f.agentId), &holder)
	return holder, err
}

// holdForApproval records the identity presented by the node. Nothing else
// changes: the current identity stays valid and the new one is served nothing.
func (f *registerFlow) holdForApproval() bool {
	target := f.agentId
	if f.mergeTargetID != "" {
		target = f.mergeTargetID
	}
	names := f.requestedConfigurationNames()
	err := store.SavePendingReregistration(f.database, f.driver, store.PendingReregistration{
		AgentID: target, NewAgentID: f.agentId, NodeName: f.nodeName, LCMVersion: f.lcmVersion, RegistrationType: f.registrationType,
		Thumbprint: f.thumbprint, Subject: f.subject, Issuer: f.issuer, NotBefore: f.notbefore, NotAfter: f.notafter,
		PublicKey: f.pubKey, KeyAlgorithm: f.keyAlgo, CertificateDER: f.certDER, ConfigurationNames: names, IP: f.ip,
	})
	if err != nil {
		logs.Errorf("[REREGISTRATION] Error recording the request for agent_id=%s: %v", target, err)
		http.Error(f.w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	logs.Infof("[REREGISTRATION] Request recorded, awaiting approval: agent_id=%s node_name=%s new_agent_id=%s", target, f.nodeName, f.agentId)
	return true
}

// ApplyPendingReregistration gives a node the identity that was approved and
// returns its agent id, which changes when the node registered again by name.
func ApplyPendingReregistration(database *sql.DB, driver string, p *store.PendingReregistration) (string, error) {
	if p.NewAgentID == p.AgentID {
		if err := upsertAgent(database, driver, p.AgentID, p.NodeName, p.LCMVersion, p.RegistrationType, p.Thumbprint, p.Subject, p.Issuer, p.NotBefore, p.NotAfter, p.PublicKey, p.KeyAlgorithm, false, false); err != nil {
			return "", err
		}
	} else {
		if err := replaceAgentIdentity(database, driver, p.AgentID, p.NewAgentID, p.NodeName, p.LCMVersion, p.RegistrationType, p.Thumbprint, p.Subject, p.Issuer, p.NotBefore, p.NotAfter, p.PublicKey, p.KeyAlgorithm, nil); err != nil {
			return "", err
		}
		AuditAgentIdentityMerge(database, driver, p.AgentID, p.NewAgentID, p.NodeName, p.Thumbprint, p.IP)
	}
	if err := storeCertificateDER(database, p.NewAgentID, p.CertificateDER); err != nil {
		return "", err
	}
	if len(p.ConfigurationNames) > 0 {
		if err := rewriteConfigurationLinks(database, driver, p.NewAgentID, p.ConfigurationNames); err != nil {
			return "", err
		}
	}
	return p.NewAgentID, store.DeletePendingReregistration(database, p.AgentID)
}

// storeCertificateDER stores the full certificate used to encrypt the credentials
// of the node's MOF.
func storeCertificateDER(database *sql.DB, agentID, der string) error {
	if der == "" {
		return nil
	}
	_, err := database.Exec(`UPDATE agents SET certificate_der = ? WHERE agent_id = ?`, der, agentID)
	return err
}

// createOrUpdateNode performs the TEMP migration, the identity merge
// or the plain upsert and sets agentOK accordingly. It does not write a response.
func (f *registerFlow) createOrUpdateNode() {
	// agentOK indicates whether the agent row actually exists in the database
	// after the upsert/migration/merge step. We only assign a configuration
	// (agent_configurations) if the agent exists, otherwise the INSERT would
	// violate the FOREIGN KEY (observed in production: "Failed to assign node
	// configuration" on MSSQL, orphan agent_id).
	agentOK := false
	if f.tempQueryErr == nil && f.tempAgentId != "" {
		// TEMP â†’ real migration.
		// SQL Server forbids modifying the agents.agent_id PK when a child table
		// (agent_tags, agent_configurations, agent_ips) references it through a
		// FOREIGN KEY: an `UPDATE agents SET agent_id = ...` fails with a
		// constraint error (observed in production on MSSQL). We therefore insert a
		// new row with the real ID, re-attach the child rows, then delete the TEMP
		// row, all within a transaction.
		if migrateErr := replaceAgentIdentity(f.database, f.driver, f.tempAgentId, f.agentId, f.nodeName, f.lcmVersion, f.registrationType, f.thumbprint, f.subject, f.issuer, f.notbefore, f.notafter, f.pubKey, f.keyAlgo, &f.newNodePersistent); migrateErr != nil {
			logs.Errorf("[REGISTER][DB] Migration of TEMP agent %s to %s failed: %v", f.tempAgentId, f.agentId, migrateErr)
		} else {
			agentOK = true
		}
	} else if f.mergeTargetID != "" {
		// Identity merge: replaces the old identity (agent_id +
		// thumbprint) with the new one while keeping tags/configs/ips/properties.
		mergeErr := replaceAgentIdentity(f.database, f.driver, f.mergeTargetID, f.agentId, f.nodeName, f.lcmVersion, f.registrationType, f.thumbprint, f.subject, f.issuer, f.notbefore, f.notafter, f.pubKey, f.keyAlgo, nil)
		if mergeErr != nil {
			logs.Errorf("[REGISTER][DB] Identity merge of agent %s to %s failed: %v", f.mergeTargetID, f.agentId, mergeErr)
		} else {
			agentOK = true
			// Explicit audit of the identity merge.
			AuditAgentIdentityMerge(f.database, f.driver, f.mergeTargetID, f.agentId, f.nodeName, f.thumbprint, f.ip)
		}
	} else {
		// Upsert of the agent's main row (enrollment or re-registration /
		// certificate renewal).
		err := upsertAgent(f.database, f.driver, f.agentId, f.nodeName, f.lcmVersion, f.registrationType, f.thumbprint, f.subject, f.issuer, f.notbefore, f.notafter, f.pubKey, f.keyAlgo, f.isNewNode, f.newNodePersistent)
		if err != nil {
			logs.Errorf("[REGISTER][DB] Error upserting agent: %v", err)
		} else {
			agentOK = true
		}
	}
	f.agentOK = agentOK
}

// applyPostRegistration quarantines a fresh tagless node (only when the switch is
// on) and stores the node's full certificate DER additively. It does not write a
// response.
func (f *registerFlow) applyPostRegistration() {
	// R3 â€” a freshly-enrolled node carries no tag; F2 â€” it is quarantined only when
	// the quarantine switch is on. It must not be served a configuration until an
	// admin tags it or forces it into a ring (with a justification). When the
	// switch is off the node behaves as before 2.0.0 (served as an Orphan). TEMP
	// migrations and identity merges keep their existing tags, so they are not
	// forced into quarantine here (the monitor recomputes membership periodically).
	if store.QuarantineEnabled(f.database) && f.agentOK && f.isNewNode && f.tempAgentId == "" && f.mergeTargetID == "" {
		if qErr := store.SetAgentQuarantine(f.database, f.agentId, true); qErr != nil {
			logs.Errorf("[REGISTER][DB] Error setting quarantine on new node: %v (agentId=%s)", qErr, f.agentId)
		} else {
			logs.Warnf("[REGISTER][QUARANTINE] New node agent_id=%s has no tag and is quarantined", f.agentId)
		}
	}

	// Store the node's full certificate (DER) ADDITIVELY and separately from the
	// upsert: the row was just created/migrated/merged (agentOK == true). We do
	// not modify the existing INSERT/UPDATE queries so as not to break anything
	// (registration, merge, TEMP migration). The DER must only be stored when the
	// certificate presented at TLS is the current certificate (which is the case
	// here). Forced rotation, by contrast, does not provide the new DER (see
	// certificate_rotation.go).
	if f.agentOK {
		if derErr := storeCertificateDER(f.database, f.agentId, f.certDER); derErr != nil {
			logs.Errorf("[REGISTER][DB] Error storing agent certificate DER: %v (agentId=%s)", derErr, f.agentId)
		}
	}
}

// requestedConfigurationNames returns the safe names of the ConfigurationNames
// field of the payload.
func (f *registerFlow) requestedConfigurationNames() (names []string) {
	configNames, ok := f.req["ConfigurationNames"]
	if !ok {
		return nil
	}
	switch vv := configNames.(type) {
	case []interface{}:
		for _, n := range vv {
			if s, ok := n.(string); ok && s != "" {
				// SEC2/F5 (R7): a configuration name becomes a filesystem
				// path / is passed to the compiler, so apply the same
				// safe-name validator; an unsafe entry is skipped (logged),
				// never written.
				if !validNodeName(s) {
					logs.Warnf("[REGISTER][VALIDATION] ConfigurationNames entry is not a safe name, skipped: agent_id=%s config_name=%q", f.agentId, s)
					continue
				}
				names = append(names, s)
			}
		}
	case string:
		if vv != "" {
			if !validNodeName(vv) {
				logs.Warnf("[REGISTER][VALIDATION] ConfigurationNames entry is not a safe name, skipped: agent_id=%s config_name=%q", f.agentId, vv)
			} else {
				names = append(names, vv)
			}
		}
	}
	return names
}

// rewriteConfigurationLinks replaces the configurations linked to a node. The
// config revision is bumped only when the link set changes: a re-registration that
// sends the same names must not invalidate persisted gate decisions (R10) and block
// rings that are already open until the next tick.
func rewriteConfigurationLinks(database *sql.DB, driver, agentID string, names []string) error {
	existing := map[string]bool{}
	if rows, qerr := database.Query(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, agentID); qerr == nil {
		for rows.Next() {
			var c string
			if rows.Scan(&c) == nil {
				existing[c] = true
			}
		}
		rows.Close()
	}
	changed := len(existing) != len(names)
	if !changed {
		for _, c := range names {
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
	return store.BumpConfigRevisionWith(database, changed, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM agent_configurations WHERE agent_id = ?`, agentID); err != nil {
			return err
		}
		for _, configName := range names {
			if driver == "sqlite" {
				if _, err := tx.Exec(`INSERT OR REPLACE INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, configName); err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?) INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, configName, agentID, configName); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// linkConfigurations rewrites the agent_configurations links from the payload and
// bumps the config revision, then binds a brand-new node to its own
// node-name-derived configuration when the payload carried none. It does not
// write a response.
func (f *registerFlow) linkConfigurations() {
	// Only replace config links when registration payload actually contains ConfigurationNames.
	names := f.requestedConfigurationNames()
	if f.agentOK {
		if len(names) == 0 {
			logs.Infof("[REGISTER][DB] No ConfigurationNames provided, keeping existing links for agentId=%s", f.agentId)
		} else if err := rewriteConfigurationLinks(f.database, f.driver, f.agentId, names); err != nil {
			logs.Errorf("[REGISTER][DB] Error rewriting configurations (rolled back): %v (agentId=%s)", err, f.agentId)
		}
	}
	if f.agentOK && f.isNewNode && f.mergeTargetID == "" && len(names) == 0 {
		// Bind the new node to its configuration and bump the config revision in
		// ONE transaction (R10): a write failure rolls back both, so a config-set
		// change is never committed without an invalidating bump. SEC2/F5: the
		// node-name-derived configuration is only linked when the name is safe.
		if f.nodeName != "" && validNodeName(f.nodeName) {
			assignErr := store.BumpConfigRevisionWith(f.database, true, func(tx *sql.Tx) error {
				if f.driver == "sqlite" {
					_, err := tx.Exec(`INSERT OR REPLACE INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, f.agentId, f.nodeName)
					return err
				}
				_, err := tx.Exec(`IF NOT EXISTS (SELECT 1 FROM agent_configurations WHERE agent_id = ? AND configuration_name = ?) INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, f.agentId, f.nodeName, f.agentId, f.nodeName)
				return err
			})
			if assignErr != nil {
				logs.Errorf("[REGISTER][CONFIG] Failed to assign node configuration %s: %v", f.nodeName, assignErr)
			}
		}
	}
}

// maybeRecompile triggers a background compilation of a freshly-enrolled node that
// should compile on enrollment, of a pre-enrolled node whose certificate is now known, or of
// a known node that registered again with another certificate. It does not write a response.
func (f *registerFlow) maybeRecompile() {
	if f.agentOK && f.mergeTargetID != "" {
		// Same node, new identity: it keeps the MOF made for its previous certificate.
		markNodeRecompileOnCertificateReplace(f.database, f.agentId, f.dec.OldThumb, f.thumbprint)
		if recompileForCertificate(f.database, f.agentId, certificateReplaced(f.dec.OldThumb, f.thumbprint)) {
			return
		}
	}
	if f.agentOK && f.tempAgentId != "" {
		// Its certificate was not known before: a MOF that is already compiled has no
		// credentials (#137).
		markNodeRecompileOnCertificateReplace(f.database, f.agentId, "", f.thumbprint)
		recompileWith(f.database, f.agentId, certificateReplaced("", f.thumbprint), compileFor(compileJoining))
		return
	}
	if f.agentOK && f.isNewNode && shouldCompileOnEnrollment(f.database, f.agentId) {
		TriggerNodeRecompileAsync(f.database, f.agentId, f.nodeName)
		return
	}
	if f.agentOK && !f.isNewNode {
		recompileForCertificate(f.database, f.agentId, certificateReplaced(f.dec.OldThumb, f.thumbprint) && f.dec.OldThumb != "")
	}
}

// auditAndRespond records the enrollment / re-registration audit entry and writes
// the RegisterResponse.
func (f *registerFlow) auditAndRespond() {
	// Audit the actual enrollment / re-registration (gap #2): the node
	// actions are otherwise only recorded as log lines. The identity
	// overwrite/collision/merge and re-registration policy events are audited
	// separately by DetectAndAuditIdentityChange.
	if f.agentOK {
		if f.isNewNode {
			_ = store.InsertAudit(f.database, f.driver, NodeActor(f.agentId), "agent.register", "agent",
				fmt.Sprintf("Node enrollment: agent_id=%s node_name=%s registration_type=%s", f.agentId, f.nodeName, f.registrationType), f.ip)
			logs.Infof("[REGISTER][SUCCESS] Node enrolled: agent_id=%s node_name=%s registration_type=%s", f.agentId, f.nodeName, f.registrationType)
		} else {
			_ = store.InsertAudit(f.database, f.driver, NodeActor(f.agentId), "agent.register", "agent",
				fmt.Sprintf("Node re-registration (certificate renewal): agent_id=%s node_name=%s registration_type=%s thumbprint=%s", f.agentId, f.nodeName, f.registrationType, f.thumbprint), f.ip)
			logs.Infof("[REGISTER][SUCCESS] Node re-registered (certificate renewal): agent_id=%s node_name=%s registration_type=%s thumbprint=%s", f.agentId, f.nodeName, f.registrationType, f.thumbprint)
		}
	}

	f.writeRegistered()
}

// writeRegistered writes the RegisterResponse.
func (f *registerFlow) writeRegistered() {
	resp := schema.RegisterResponse{AgentId: f.agentId}
	f.w.Header().Set("Content-Type", "application/json")
	f.w.Header().Set("ProtocolVersion", "2.0")
	_ = json.NewEncoder(f.w).Encode(resp)
}

// RegisterHandler handles the initial registration (POST /PSDSCPullServer.svc/Nodes)
func RegisterHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f := &registerFlow{w: w, r: r, database: dbConn, driver: config.Current.Database.Driver}
		f.ip = auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
		if !f.readRequest() {
			return
		}
		f.loadPersistencePolicy()
		if !f.resolveRegistration() {
			return
		}
		if !f.validateRegistration() {
			return
		}
		if !f.applyReregistrationPolicy() {
			return
		}
		if f.dec.Action == ReregPending {
			if f.holdForApproval() {
				f.writeRegistered()
			}
			return
		}
		f.createOrUpdateNode()
		if !f.agentOK {
			// The node must not believe it is registered: nothing was stored.
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		f.applyPostRegistration()
		f.linkConfigurations()
		if f.isNewNode {
			store.RefreshRolloutForNewNode(f.database, f.driver, f.agentId)
		}
		f.maybeRecompile()
		f.auditAndRespond()
	}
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
		// The subsequent re-registration of a persistent node will be
		// subject to the re-registration policy.
		persistentVal := 0
		if persistent {
			persistentVal = 1
		}
		if driver == "sqlite" {
			// DO NOTHING: a concurrent registration of the same id must not be replaced.
			_, err := database.Exec(`INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, state, config_apply_state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending') ON CONFLICT(agent_id) DO NOTHING`,
				agentId, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal, "pending_apply")
			return err
		}
		_, err := database.Exec(`IF NOT EXISTS (SELECT 1 FROM agents WHERE agent_id = ?) INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, registered_at, last_communication, state, has_error_last_report, config_apply_state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE(), GETUTCDATE(), 'pending_apply', 0, 'pending')`,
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
	// OPT3/F20: a DB error reading the old thumbprint is fail-closed (returned),
	// not silently read as "" which would treat every re-registration as a cert
	// replacement.
	if _, err := store.QueryOptional(database.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, agentId), &oldThumb); err != nil {
		return err
	}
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
// (every table that refers to an agent, except reports) and the deletion of the
// old row, all within a transaction. The ring and the maintenance chosen by an
// administrator follow the node, and so does its internal_dsc_id.
//
// Two use cases:
//   - TEMP-* â†’ real ID migration (pre-enrollment that registers).
//   - Identity merge: a node that lost its LCM state registers again under the
//     same node_name with a new agent_id. The new identity replaces the old one
//     (agent_id + thumbprint) while the tags / configurations are kept.
//
// `persistent` is the value to apply to the new row; nil keeps that of the old one.
func replaceAgentIdentity(database *sql.DB, driver, oldAgentID, newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo string, persistent *bool) error {
	tx, err := database.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	preEnrolled := store.IsPreEnrolment(oldAgentID)
	approved := ""
	if preEnrolled {
		// The node was in the trash, and starts again (reenrolFromTrash).
		purged, err := store.PurgeTrashedAgentTx(tx, newAgentID)
		if err != nil {
			return fmt.Errorf("purge %s from the trash: %w", newAgentID, err)
		}
		if purged {
			logs.Infof("[REREGISTRATION] agent_id=%s node_name=%s leaves the trash and starts again with its new pre-enrolment", newAgentID, nodeName)
		}
		approved = store.RingMemberDigestTx(tx, oldAgentID)
	}
	carried := []string{"maintenance", "maintenance_reason", "maintenance_since", "effective_group_id", "quarantined", "internal_dsc_id"}
	persistentVal := 0
	if persistent == nil {
		carried = append(carried, "persistent")
	} else if *persistent {
		persistentVal = 1
	}
	// A plain INSERT: the new id must not belong to a node any more.
	if driver == "sqlite" {
		_, err = tx.Exec(`INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, state, config_apply_state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')`,
			newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal, "pending_apply")
	} else {
		_, err = tx.Exec(`INSERT INTO agents (agent_id, node_name, lcm_version, registration_type, certificate_thumbprint, certificate_subject, certificate_issuer, certificate_notbefore, certificate_notafter, certificate_public_key, certificate_key_algorithm, persistent, registered_at, last_communication, state, has_error_last_report, config_apply_state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, GETUTCDATE(), GETUTCDATE(), 'pending_apply', 0, 'pending')`,
			newAgentID, nodeName, lcmVersion, registrationType, thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, persistentVal)
	}
	if err != nil {
		return fmt.Errorf("insert new agent %s: %w", newAgentID, err)
	}

	for _, q := range []string{
		`UPDATE agent_tags SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE agent_configurations SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE agent_ips SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE node_properties SET node_id = ? WHERE node_id = ?`,
		`UPDATE error_occurrences SET node_id = ? WHERE node_id = ?`,
		`UPDATE ring_deployment_members SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE agent_group_assignments SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE drift_events SET agent_id = ? WHERE agent_id = ?`,
		`UPDATE drift_state SET agent_id = ? WHERE agent_id = ?`,
	} {
		if _, err := tx.Exec(q, newAgentID, oldAgentID); err != nil {
			return fmt.Errorf("reattach children from %s to %s: %w", oldAgentID, newAgentID, err)
		}
	}

	for _, col := range carried {
		if _, err := tx.Exec(`UPDATE agents SET `+col+` = (SELECT o.`+col+` FROM agents o WHERE o.agent_id = ?) WHERE agent_id = ?`, oldAgentID, newAgentID); err != nil {
			return fmt.Errorf("carry %s from %s to %s: %w", col, oldAgentID, newAgentID, err)
		}
	}

	if preEnrolled {
		if err := store.MoveApprovedMemberTx(tx, oldAgentID, approved, newAgentID, store.RingMemberDigestTx(tx, newAgentID)); err != nil {
			return fmt.Errorf("approval of the ring of %s: %w", newAgentID, err)
		}
	}
	if err := store.DeletePendingReregistrationTx(tx, oldAgentID); err != nil {
		return fmt.Errorf("delete the pending request of %s: %w", oldAgentID, err)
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
//     (Â§2.2.2.6 header example);
//   - the braced dashed form: {34C8104D-F7BA-4672-8226-0809B0A3BEC3} (Â§2.2.3.4 URI
//     example â€” the registration URI is Nodes(AgentId='<AgentID>') with
//     AgentID = UUID per Â§3.9);
//   - the compact 32-hex no-dash form.
//
// It deliberately normalizes (strips -, {, }) and checks for exactly 32 hex
// characters, so a spec-compliant GUID is never flagged by the soft registration
// validation â€” only genuinely non-GUID values are.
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

// validNodeName delegates to the single source of truth, service.ValidNodeName
// (SEC2/F5, R7): see internal/service/nodename.go. The legacy layout of
// Compile-Configurations.ps1 builds paths from the node name, so a name with path
// separators or a traversal sequence would escape the output directory
// (definitions/node/<NodeName>.psd1, Join-Path $OutputPath $NodeName,
// <NodeName>.mof). It intentionally excludes non-ASCII computer names.
func validNodeName(s string) bool {
	return service.ValidNodeName(s)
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
// Per the MS-DSCPM schema, AgentId is a GUID (free-form if absent â†’ generated)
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
		actor := NodeActor(agentId)
		if agentId != "" && !isValidGUID(agentId) {
			details := fmt.Sprintf("AgentId is not a valid GUID (accepted, lax validation): agent_id=%s node_name=%s", agentId, nodeName)
			_ = store.InsertAudit(database, driver, actor, "agent.register_validation", "agent", details, ip)
			logs.Warnf("[REGISTER][VALIDATION] %s", details)
		}
		if strings.TrimSpace(nodeName) == "" {
			details := fmt.Sprintf("NodeName is empty/whitespace (accepted, lax validation): agent_id=%s", agentId)
			_ = store.InsertAudit(database, driver, actor, "agent.register_validation", "agent", details, ip)
			logs.Warnf("[REGISTER][VALIDATION] %s", details)
		}
		if nodeName != "" && !validNodeName(nodeName) {
			// SEC2/F5 (R7): the name is accepted (lax) but marked unsafe, so it is
			// never passed to the compiler / used as a filesystem path. An
			// observational audit records it.
			details := fmt.Sprintf("NodeName is not a safe name (accepted, not compiled, lax validation): agent_id=%s node_name=%s", agentId, nodeName)
			_ = store.InsertAudit(database, driver, actor, "agent.register_validation", "agent", details, ip)
			logs.Warnf("[REGISTER][VALIDATION] %s", details)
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
	if nodeName != "" && !validNodeName(nodeName) {
		// SEC2/F5 (R7): a name that would be used as a filesystem path component
		// or handed to the compiler must be safe. Reject it (with an audit entry
		// by the caller) rather than risk a path escape.
		return true, fmt.Sprintf("NodeName is not a safe name: %s", nodeName)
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
