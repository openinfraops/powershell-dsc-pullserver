package dsc

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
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
// credentials. needs_recompile records that the MOF must be compiled again with the
// new certificate. It is deliberately NOT recompiled here: after a rotation the
// node's certificate_der is still the OLD certificate until the node presents
// its new certificate at the next TLS handshake (refreshAgentCertificateDER, which
// then starts the compilation), so
// an immediate recompile would produce a MOF without an injected credential.
func markNodeRecompileOnCertificateReplace(database *sql.DB, agentId, oldThumb, newThumb string) {
	if database == nil || agentId == "" || !certificateReplaced(oldThumb, newThumb) {
		return
	}
	if _, err := database.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, agentId); err != nil {
		msg := fmt.Sprintf("[CERTROTATION] Failed to mark needs_recompile for agentId=%q after certificate replacement: %v", agentId, err)
		slog.Error(msg)
		return
	}
	msg := fmt.Sprintf("[CERTROTATION] Certificate replaced for agentId=%q: marking needs_recompile=1 (thumbprint %q -> %q)", agentId, oldThumb, newThumb)
	slog.Info(msg)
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
		slog.Error(msg)
		return
	}
	// Forced request by an admin ("renew now" button): we emit the header
	// regardless of the window or the global activation flag.
	if force == 1 {
		w.Header().Set("DSC-certificateRotation", "True")
		msg := fmt.Sprintf("[CERTROTATION] Soliciting certificate rotation for agentId=%q: forced by admin (force_cert_rotation=1)", agentId)
		slog.Info(msg)
		return
	}
	settings, err := store.GetDscSettings(dbConn)
	if err != nil {
		logs.Errorf("[CERTROTATION] Failed to load dsc_settings: %v", err)
		return
	}
	if !settings.CertificateRotationEnabled {
		return
	}
	needs, err := certNeedsRotation(notAfter, settings.CertificateRenewalDays, time.Now().UTC())
	if err != nil {
		logs.Errorf("[CERTROTATION] Failed to evaluate certificate renewal for agentId=%q: %v", agentId, err)
		return
	}
	if needs {
		w.Header().Set("DSC-certificateRotation", "True")
		msg := fmt.Sprintf("[CERTROTATION] Soliciting certificate rotation for agentId=%q: certificate within renewal window (notAfter=%q, days=%d)", agentId, notAfter, settings.CertificateRenewalDays)
		slog.Info(msg)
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
//
// The store is injected at route registration (OPT6/F24): the handler holds no
// sql.DB handle and runs no SQL of its own.
func CertificateRotationHandler(s *store.NodeStore, w http.ResponseWriter, r *http.Request) {
	agentId := certificateRotationAgentID(w, r)
	if agentId == "" {
		return
	}
	database := s.DB()
	if database == nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	logs.Infof("[CERTROTATION] Start for agentId=%q (raw=%s)", agentId, r.PathValue("node"))

	if !authenticateNode(w, r, database, s, agentId) {
		return
	}
	req, ok := parseRotationRequest(w, r, agentId)
	if !ok {
		return
	}
	if !validateNewCertificate(w, s, agentId, req) {
		return
	}
	if !persistRotation(w, r, s, agentId, req, database) {
		return
	}
	writeRotationResponse(w)
}

// certificateRotationAgentID extracts the AgentId from the URL path segment. It
// writes a 400 and returns "" when the segment carries no AgentId.
func certificateRotationAgentID(w http.ResponseWriter, r *http.Request) string {
	agentId := utils.ExtractAgentId(r.PathValue("node"))
	if agentId == "" {
		http.Error(w, "Bad request: missing AgentId", http.StatusBadRequest)
		return ""
	}
	return agentId
}

// rotationRequest is the parsed CertificateInformation of a node-initiated
// certificate rotation request (§3.12).
type rotationRequest struct {
	thumbprint string
	subject    string
	issuer     string
	notbefore  string
	notafter   string
	pubKey     string
	keyAlgo    string
}

// authenticateNode establishes that the caller is the node it claims to be (the
// presented client certificate must match the registered node's certificate) and
// that a node-initiated rotation is authorized in the current configuration. It
// writes the refusal response and returns false on any failure.
func authenticateNode(w http.ResponseWriter, r *http.Request, database *sql.DB, s *store.NodeStore, agentId string) bool {
	// Identity binding: the presented client certificate (the CURRENT one) must
	// match the node requesting the rotation.
	if ok, cause := verifyNodeCertBinding(r, database, agentId); !ok {
		logs.Warnf("[CERTROTATION] Certificate-to-node binding refused for agentId=%q: %s", agentId, cause)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return false
	}

	// Refuse a node-initiated rotation when client-certificate validation is
	// disabled. The security of CertificateRotation rests on the node proving it
	// holds the CURRENT certificate (verifyNodeCertBinding, proof of possession).
	// When enable_client_cert_validation is false that binding is skipped (the
	// deployment explicitly opted out of mTLS identity), so the endpoint would
	// accept an unsolicited rotation without any identity check — an attacker who
	// can reach the endpoint could replace a node's certificate. Fail closed.
	if config.Current == nil || !config.Current.DSCPullServer.ClientCertValidationEnabled() {
		logs.Warnf("[CERTROTATION] Refusing node-initiated certificate rotation for agentId=%q: client-certificate validation is disabled (enable_client_cert_validation=false), the node identity cannot be established", agentId)
		http.Error(w, "Forbidden: certificate rotation requires client-certificate validation", http.StatusForbidden)
		return false
	}

	// The rotation is only accepted if the server signaled the need (header
	// DSC-certificateRotation previously emitted): global activation in the
	// database OR a forced admin request ("renew now" button). Per §3.12
	// (MAY: the server may reject an unsolicited rotation).
	force, found, err := s.RotationForceFlag(agentId)
	// OPT3/F20: a DB error on this serving path must not silently read as
	// "force=0" (which would then answer 403); fail closed with 500.
	if err != nil {
		logs.Errorf("[CERTROTATION] Error reading rotation flag for agentId=%q: %v", agentId, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	if !found {
		force = 0
	}
	settings, err := store.GetDscSettings(database)
	rotationAllowed := (err == nil && settings.CertificateRotationEnabled) || force == 1
	if !rotationAllowed {
		// Un-solicited rotation: the server only accepts a CertificateRotation it
		// explicitly solicited (DSC-certificateRotation header, §2.2.2.8). §3.12
		// allows the server to reject such a request; 403 Forbidden is the
		// spec-appropriate code (409 Conflict is reserved for "rotation already in
		// progress", see §3.12).
		logs.Warnf("[CERTROTATION] Certificate rotation not enabled for agentId=%q: rejecting", agentId)
		http.Error(w, "Forbidden: certificate rotation is not enabled", http.StatusForbidden)
		return false
	}
	return true
}

// parseRotationRequest reads the bounded request body and extracts the new
// CertificateInformation. It writes the refusal response and returns ok=false on
// an unreadable body, invalid JSON or a missing CertificateInformation.
func parseRotationRequest(w http.ResponseWriter, r *http.Request, agentId string) (*rotationRequest, bool) {
	body, err := readBodyLimited(w, r, maxDSCRequestBody)
	if err != nil {
		return nil, false
	}
	var req map[string]interface{}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "Bad request: invalid JSON", http.StatusBadRequest)
		return nil, false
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
		// The body is NOT echoed in the log (F25): it can carry certificate/key
		// material, which must never be written to the log.
		logs.Warnf("[CERTROTATION] Bad request for agentId=%q: CertificateInformation missing", agentId)
		http.Error(w, "Bad request: CertificateInformation missing", http.StatusBadRequest)
		return nil, false
	}
	thumbprint := strings.ToLower(strings.TrimSpace(asString(certInfo["Thumbprint"])))
	// Public key of the NEW certificate, carried by the "PublicKey" field of the
	// CertificateInformation (base64, §3.12). The certificate presented at TLS is
	// the OLD one, so it cannot be extracted from the handshake. If the field is
	// absent/unreadable, we keep the existing value (COALESCE): the node's next
	// re-registration will refresh it from the current cert.
	pubKey, keyAlgo := parsePublicKeyField(asString(certInfo["PublicKey"]))
	return &rotationRequest{
		thumbprint: thumbprint,
		subject:    asString(certInfo["Subject"]),
		issuer:     asString(certInfo["Issuer"]),
		notbefore:  asString(certInfo["NotBefore"]),
		notafter:   asString(certInfo["NotAfter"]),
		pubKey:     pubKey,
		keyAlgo:    keyAlgo,
	}, true
}

// validateNewCertificate checks the NEW certificate fields before any state is
// changed: a thumbprint is required, the validity window must be sane (NotBefore
// <= NotAfter, and NotAfter not already in the past when it can be parsed), and
// the thumbprint must not already be bound to another node. It writes the refusal
// response and returns ok=false on invalid input. No certificate/key material is
// logged (F25).
func validateNewCertificate(w http.ResponseWriter, s *store.NodeStore, agentId string, req *rotationRequest) bool {
	if req.thumbprint == "" {
		http.Error(w, "Bad request: CertificateInformation.Thumbprint missing", http.StatusBadRequest)
		return false
	}
	if !validRotationWindow(req.notbefore, req.notafter) {
		http.Error(w, "Bad request: invalid certificate validity window", http.StatusBadRequest)
		return false
	}
	inUse, err := s.CertificateThumbprintInUse(agentId, req.thumbprint)
	if err != nil {
		logs.Errorf("[CERTROTATION] Error checking thumbprint uniqueness for agentId=%q: %v", agentId, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	if inUse {
		logs.Warnf("[CERTROTATION] Refusing certificate rotation for agentId=%q: thumbprint already bound to another node", agentId)
		http.Error(w, "Conflict: certificate thumbprint is already bound to another node", http.StatusConflict)
		return false
	}
	return true
}

// validRotationWindow reports whether the NotBefore/NotAfter pair is sane: when
// both parse, NotBefore must not be after NotAfter; when NotAfter parses to a
// definite past instant the certificate is already expired and must be refused. A
// missing or unparseable date is not proof of invalidity, so it does not reject
// (the LCM often omits NotBefore).
func validRotationWindow(notbefore, notafter string) bool {
	nb, nbErr := parseCertTime(notbefore)
	na, naErr := parseCertTime(notafter)
	if nbErr == nil && !nb.IsZero() && naErr == nil && !na.IsZero() && nb.After(na) {
		return false
	}
	if naErr == nil && !na.IsZero() && na.Before(time.Now().UTC()) {
		return false
	}
	return true
}

// persistRotation applies an accepted rotation: it re-verifies the node still
// exists, records the new certificate fields (the old one is retired in place by
// RotateCertificate) and clears the forced-renewal flag, marks the compiled MOF
// stale, and audits the change. It writes the refusal response and returns
// ok=false on a database error. Every failure path returns WITHOUT having changed
// the node's certificate (the old one stays valid).
func persistRotation(w http.ResponseWriter, r *http.Request, s *store.NodeStore, agentId string, req *rotationRequest, database *sql.DB) bool {
	// Check that the node exists (404 otherwise).
	exists, err := s.NodeExists(agentId)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	if !exists {
		http.Error(w, "Not found", http.StatusNotFound)
		return false
	}

	// Read the node's CURRENT (old) thumbprint so the audit records the
	// before/after value of the rotation (before_value -> after_value). OPT3/F20:
	// a DB error here is fail-closed (500) rather than silently reading "".
	oldThumb, _, err := s.NodeThumbprint(agentId)
	if err != nil {
		logs.Errorf("[CERTROTATION] Error reading old thumbprint for agentId=%q: %v", agentId, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return false
	}

	// Updates the certificate and clears the forced renewal flag: the rotation
	// succeeded, the node must no longer be solicited "ASAP".
	if err := s.RotateCertificate(agentId, req.thumbprint, req.subject, req.issuer, req.notbefore, req.notafter, req.pubKey, req.keyAlgo); err != nil {
		logs.Errorf("[CERTROTATION] Failed to update certificate for agentId=%q: %v", agentId, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	logs.Infof("[CERTROTATION] Rotated certificate for agentId=%q: new thumbprint=%s", agentId, req.thumbprint)

	// The node's certificate was replaced: the MOF compiled with the previous
	// certificate (the credentials are encrypted with it) is now stale and must
	// be marked for recompilation so the new certificate is used.
	markNodeRecompileOnCertificateReplace(database, agentId, oldThumb, req.thumbprint)

	// Audit the node-initiated rotation (actor node:<agent_id>). The identity is
	// established (mTLS validation enabled + binding checked above), so the
	// before/after thumbprints and the source IP are trustworthy. Best-effort: a
	// failure to write the audit never breaks the already-completed rotation.
	driver := config.Current.Database.Driver
	ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
	_ = store.InsertAuditBeforeAfter(database, driver, NodeActor(agentId), "agent.certificate_rotation", "agent",
		fmt.Sprintf("Node-initiated certificate rotation for agent_id=%s: certificate thumbprint changed %s -> %s", agentId, oldThumb, req.thumbprint),
		oldThumb, req.thumbprint, ip)

	return true
}

// writeRotationResponse emits the §3.12.5.1.1.2 "Response Body: None" response
// with status 201 Created.
func writeRotationResponse(w http.ResponseWriter) {
	w.Header().Set("ProtocolVersion", "2.0")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
}
