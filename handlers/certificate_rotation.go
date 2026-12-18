package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/utils"
)

// parseCertTime interprets a certificate date in the format sent by the LCM.
// Windows DSC serializes these dates as free-form strings (RFC3339 with or
// without fraction, .NET format, date only, etc.). We try a list of known
// layouts; an empty string returns the zero time.Time (no error) so that the
// caller treats "no date" as "no rotation required".
func parseCertTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999Z07:00",
		"2006-01-02T15:04:05Z07:00",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"01/02/2006",
		time.RFC1123Z,
		time.RFC1123,
		"20060102150405Z",
		"20060102150405.0000000Z",
		"20060102150405",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, value); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized certificate time format %q", value)
}

// certNeedsRotation reports whether the certificate (whose NotAfter is given)
// needs renewing: it is already expired, or expires within the next
// renewalDays days. An unknown or unreadable expiration date triggers a
// rotation (fail-safe: we prefer to propose renewal).
func certNeedsRotation(notAfter string, renewalDays int, now time.Time) (bool, error) {
	if renewalDays <= 0 {
		return false, nil
	}
	expiresAt, err := parseCertTime(notAfter)
	if err != nil {
		// Unreadable date: we cannot prove the certificate is valid, so we
		// propose renewal.
		return true, nil
	}
	if expiresAt.IsZero() {
		return false, nil
	}
	threshold := now.Add(time.Duration(renewalDays) * 24 * time.Hour)
	return !expiresAt.After(threshold), nil
}

// certificateReplaced reports whether the certificate thumbprint actually
// changed (the node now presents a different certificate than before). A
// renewal / re-registration that re-sends the SAME certificate (a metadata
// refresh, or a re-registration where the LCM re-enrolls with the same cert) is
// NOT a replacement: the compiled MOF remains valid and must not be recompiled.
// An empty new thumbprint is never a replacement (nothing was stored).
func certificateReplaced(oldThumb, newThumb string) bool {
	newThumb = strings.TrimSpace(newThumb)
	if newThumb == "" {
		return false
	}
	// No thumbprint was previously stored: the node gains a certificate, so any
	// non-empty new thumbprint is a replacement (the previous MOF, compiled
	// without an encryption certificate, must be recompiled to embed the secret).
	if strings.TrimSpace(oldThumb) == "" {
		return true
	}
	return !strings.EqualFold(strings.TrimSpace(oldThumb), newThumb)
}

// markNodeRecompileOnCertificateReplace marks an agent needs_recompile=1 when its
// certificate thumbprint was actually replaced (cf. certificateReplaced).
//
// The configuration compiler encrypts the credentials embedded in each MOF with
// the node's current certificate (the DER, cf. db.GetAgentCurrentCertificateDER /
// validCurrentCertificateDER). After a certificate replacement the previously
// compiled MOF is stale: it is encrypted for the PREVIOUS certificate, so the
// node — which now holds the new private key — can no longer decrypt those
// credentials. needs_recompile is the trigger that (re)compiles the MOF with the
// new certificate. It is deliberately NOT recompiled here: after a rotation the
// node's certificate_der is still the OLD certificate until the node presents
// its new certificate at the next TLS handshake (refreshAgentCertificateDER), so
// an immediate recompile would produce a MOF without an injected credential.
func markNodeRecompileOnCertificateReplace(database *sql.DB, agentId, oldThumb, newThumb string) {
	if database == nil || agentId == "" || !certificateReplaced(oldThumb, newThumb) {
		return
	}
	if _, err := database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId); err != nil {
		msg := fmt.Sprintf("[CERTROTATION] Failed to mark needs_recompile for agentId=%q after certificate replacement: %v", agentId, err)
		log.Printf("%s", msg)
		_ = logs.WriteLogFile(msg)
		return
	}
	msg := fmt.Sprintf("[CERTROTATION] Certificate replaced for agentId=%q: marking needs_recompile=1 (thumbprint %q -> %q)", agentId, oldThumb, newThumb)
	log.Printf("%s", msg)
	_ = logs.WriteLogFile(msg)
}

// maybeSetCertificateRotationHeader emits the response header
// "DSC-certificateRotation: True" (§2.2.2.8, MAY) if renewal is enabled in the
// database (dsc_settings.certificate_rotation_enabled) and the node's
// certificate is within the certificate_renewal_days window (or already
// expired). The header invites the client (LCM) to attempt the CertificateRotation message.
//
// Called by the DSC handlers tied to a node (GetDscAction, ConfigurationContent,
// SendReport). It must be invoked before writing the response (before WriteHeader).
func maybeSetCertificateRotationHeader(w http.ResponseWriter, dbConn *sql.DB, agentId string) {
	if dbConn == nil {
		return
	}
	var force int
	var notAfter string
	// CAST(... AS INT): force_cert_rotation is BIT (MSSQL) or INTEGER (SQLite).
	// The CAST makes the int scan portable across both drivers.
	if err := dbConn.QueryRow(`SELECT CAST(force_cert_rotation AS INT), certificate_notafter FROM agents WHERE agent_id = ?`, agentId).Scan(&force, &notAfter); err != nil {
		msg := fmt.Sprintf("[CERTROTATION] Failed to read agent %q for rotation decision: %v", agentId, err)
		log.Printf("%s", msg)
		_ = logs.WriteLogFile(msg)
		return
	}
	// Forced request by an admin ("renew now" button): we emit the header
	// regardless of the window or the global activation flag.
	if force == 1 {
		w.Header().Set("DSC-certificateRotation", "True")
		msg := fmt.Sprintf("[CERTROTATION] Soliciting certificate rotation for agentId=%q: forced by admin (force_cert_rotation=1)", agentId)
		log.Printf("%s", msg)
		_ = logs.WriteLogFile(msg)
		return
	}
	settings, err := db.GetDscSettings(dbConn)
	if err != nil {
		_ = logs.WriteLogFile(fmt.Sprintf("[CERTROTATION] Failed to load dsc_settings: %v", err))
		return
	}
	if !settings.CertificateRotationEnabled {
		return
	}
	needs, err := certNeedsRotation(notAfter, settings.CertificateRenewalDays, time.Now().UTC())
	if err != nil {
		_ = logs.WriteLogFile(fmt.Sprintf("[CERTROTATION] Failed to evaluate certificate renewal for agentId=%q: %v", agentId, err))
		return
	}
	if needs {
		w.Header().Set("DSC-certificateRotation", "True")
		msg := fmt.Sprintf("[CERTROTATION] Soliciting certificate rotation for agentId=%q: certificate within renewal window (notAfter=%q, days=%d)", agentId, notAfter, settings.CertificateRenewalDays)
		log.Printf("%s", msg)
		_ = logs.WriteLogFile(msg)
	}
}

// asString returns the string value of a key in a JSON object, or "".
func asString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// asObject returns the nested JSON object following the chain of keys (path).
// Returns nil if any level is missing or is not an object.
func asObject(v interface{}, path ...string) map[string]interface{} {
	cur := v
	for _, key := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = m[key]
	}
	m, ok := cur.(map[string]interface{})
	if !ok {
		return nil
	}
	return m
}

// CertificateRotationHandler handles POST /PSDSCPullServer.svc/Nodes(AgentId='...')/CertificateRotation
// (§3.12 of MS-DSCPM). The client (LCM) publishes its new certificate there; the
// server updates the node's certificate fields in place, without touching
// registered_at / state / last_communication.
//
// Security: the identity binding (verifyNodeCertBinding) requires the
// certificate presented at TLS to be the one currently registered for this node
// (the OLD certificate). The request body carries the NEW CertificateInformation.
// Thus an attacker who intercepts the request cannot renew the certificate of a
// node for which they do not hold the old private key (no hijacking vector: they
// would already need to possess the current certificate to be allowed to replace it).
func CertificateRotationHandler(w http.ResponseWriter, r *http.Request) {
	rawId := r.PathValue("node")
	agentId := utils.ExtractAgentId(rawId)
	if agentId == "" {
		http.Error(w, "Bad request: missing AgentId", http.StatusBadRequest)
		return
	}
	database := db.Shared()
	if database == nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	_ = logs.WriteLogFile(fmt.Sprintf("[CERTROTATION] Start for agentId=%q (raw=%s)", agentId, rawId))

	// Identity binding: the presented client certificate (the CURRENT one) must
	// match the node requesting the rotation.
	if ok, cause := verifyNodeCertBinding(r, database, agentId); !ok {
		_ = logs.WriteLogFile(fmt.Sprintf("[CERTROTATION] Certificate-to-node binding refused for agentId=%q: %s", agentId, cause))
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	// Refuse a node-initiated rotation when client-certificate validation is
	// disabled. The security of CertificateRotation rests on the node proving it
	// holds the CURRENT certificate (verifyNodeCertBinding, proof of possession).
	// When enable_client_cert_validation is false that binding is skipped (the
	// deployment explicitly opted out of mTLS identity), so the endpoint would
	// accept an unsolicited rotation without any identity check — an attacker who
	// can reach the endpoint could replace a node's certificate. Fail closed.
	if global.AppConfig == nil || !global.AppConfig.DSCPullServer.ClientCertValidationEnabled() {
		msg := fmt.Sprintf("[CERTROTATION] Refusing node-initiated certificate rotation for agentId=%q: client-certificate validation is disabled (enable_client_cert_validation=false), the node identity cannot be established", agentId)
		_ = logs.WriteLogFile(msg)
		http.Error(w, "Forbidden: certificate rotation requires client-certificate validation", http.StatusForbidden)
		return
	}

	// The rotation is only accepted if the server signaled the need (header
	// DSC-certificateRotation previously emitted): global activation in the
	// database OR a forced admin request ("renew now" button). Per §3.12
	// (MAY: the server may reject an unsolicited rotation).
	var force int
	_ = database.QueryRow(`SELECT CAST(force_cert_rotation AS INT) FROM agents WHERE agent_id = ?`, agentId).Scan(&force)
	settings, err := db.GetDscSettings(database)
	rotationAllowed := (err == nil && settings.CertificateRotationEnabled) || force == 1
	if !rotationAllowed {
		// Un-solicited rotation: the server only accepts a CertificateRotation it
		// explicitly solicited (DSC-certificateRotation header, §2.2.2.8). §3.12
		// allows the server to reject such a request; 403 Forbidden is the
		// spec-appropriate code (409 Conflict is reserved for "rotation already in
		// progress", see §3.12).
		_ = logs.WriteLogFile(fmt.Sprintf("[CERTROTATION] Certificate rotation not enabled for agentId=%q: rejecting", agentId))
		http.Error(w, "Forbidden: certificate rotation is not enabled", http.StatusForbidden)
		return
	}

	body, err := readBodyLimited(w, r, maxDSCRequestBody)
	if err != nil {
		return
	}
	var req map[string]interface{}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "Bad request: invalid JSON", http.StatusBadRequest)
		return
	}
	// The client (LCM) wraps the new certificate under
	// "RotationInformation"."CertificateInformation" (the "RotateCertificate
	// request" schema, §3.12). We also accept the older flat
	// "CertificateInformation" at the root for backward compatibility.
	certInfo := asObject(req, "RotationInformation", "CertificateInformation")
	if certInfo == nil {
		certInfo = asObject(req, "CertificateInformation")
	}
	if certInfo == nil {
		_ = logs.WriteLogFile(fmt.Sprintf("[CERTROTATION] Bad request for agentId=%q: CertificateInformation missing (body=%s)", agentId, string(body)))
		http.Error(w, "Bad request: CertificateInformation missing", http.StatusBadRequest)
		return
	}
	thumbprint := strings.ToLower(strings.TrimSpace(asString(certInfo["Thumbprint"])))
	if thumbprint == "" {
		http.Error(w, "Bad request: CertificateInformation.Thumbprint missing", http.StatusBadRequest)
		return
	}
	subject := asString(certInfo["Subject"])
	issuer := asString(certInfo["Issuer"])
	notbefore := asString(certInfo["NotBefore"])
	notafter := asString(certInfo["NotAfter"])
	// Public key of the NEW certificate, carried by the "PublicKey" field of the
	// CertificateInformation (base64, §3.12). The certificate presented at TLS is
	// the OLD one, so it cannot be extracted from the handshake. If the field is
	// absent/unreadable, we keep the existing value (COALESCE): the node's next
	// re-registration will refresh it from the current cert.
	pubKey, keyAlgo := parsePublicKeyField(asString(certInfo["PublicKey"]))

	// Check that the node exists (404 otherwise).
	var exists int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, agentId).Scan(&exists); err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if exists == 0 {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	// Read the node's CURRENT (old) thumbprint so the audit records the
	// before/after value of the rotation (before_value -> after_value).
	var oldThumb string
	_ = database.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, agentId).Scan(&oldThumb)

	// Updates the certificate and clears the forced renewal flag: the rotation
	// succeeded, the node must no longer be solicited "ASAP".
	if _, err := database.Exec(`UPDATE agents SET certificate_thumbprint=?, certificate_subject=?, certificate_issuer=?, certificate_notbefore=?, certificate_notafter=?, certificate_public_key=COALESCE(NULLIF(?, ''), certificate_public_key), certificate_key_algorithm=COALESCE(NULLIF(?, ''), certificate_key_algorithm), force_cert_rotation=0 WHERE agent_id=?`,
		thumbprint, subject, issuer, notbefore, notafter, pubKey, keyAlgo, agentId); err != nil {
		_ = logs.WriteLogFile(fmt.Sprintf("[CERTROTATION] Failed to update certificate for agentId=%q: %v", agentId, err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	_ = logs.WriteLogFile(fmt.Sprintf("[CERTROTATION] Rotated certificate for agentId=%q: new thumbprint=%s", agentId, thumbprint))

	// The node's certificate was replaced: the MOF compiled with the previous
	// certificate (the credentials are encrypted with it) is now stale and must
	// be marked for recompilation so the new certificate is used.
	markNodeRecompileOnCertificateReplace(database, agentId, oldThumb, thumbprint)

	// Audit the node-initiated rotation (actor node:<agent_id>). The identity is
	// established (mTLS validation enabled + binding checked above), so the
	// before/after thumbprints and the source IP are trustworthy. Best-effort: a
	// failure to write the audit never breaks the already-completed rotation.
	driver := global.AppConfig.Database.Driver
	ip := auth.ClientIP(r, global.AppConfig.WebUI.TrustedProxies)
	_ = db.InsertAuditBeforeAfter(database, driver, nodeActor(agentId), "agent.certificate_rotation", "agent",
		fmt.Sprintf("Node-initiated certificate rotation for agent_id=%s: certificate thumbprint changed %s -> %s", agentId, oldThumb, thumbprint),
		oldThumb, thumbprint, ip)

	// Response: no data (§3.12.5.1.1.2 "Response Body: None"), status 201 Created.
	w.Header().Set("ProtocolVersion", "2.0")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
}
