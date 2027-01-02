package dsc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// clientCertThumbprint returns the SHA-1 thumbprint (lowercase hex) of the first
// client certificate presented by the node, or "" if no certificate was
// presented (e.g. over plain HTTP).
func clientCertThumbprint(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	sum := sha1.Sum(r.TLS.PeerCertificates[0].Raw)
	return strings.ToLower(hex.EncodeToString(sum[:]))
}

// clientCertificateDER returns the client certificate (DER) presented by the node
// during the TLS handshake, encoded as standard base64 (one line), or "" if no
// certificate was presented. This DER is the node's CURRENT certificate (the one
// whose private key the node holds), used by the server to rebuild a .cer so
// that DSC encrypts the credentials in the MOF.
func clientCertificateDER(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(r.TLS.PeerCertificates[0].Raw)
}

// clientCertInfo returns the full identity of the client certificate presented at
// TLS (SHA-1 lowercase hex thumbprint, subject, issuer, NotBefore, NotAfter).
// It is the source of truth for the node's CURRENT certificate: the thumbprint
// is sha1(raw), which ensures consistency with certificate_der and
// certificate_public_key (all derived from the same certificate). Returns empty
// strings if no certificate was presented (e.g. plain HTTP).
func clientCertInfo(r *http.Request) (thumbprint, subject, issuer, notbefore, notafter string) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", "", "", "", ""
	}
	pc := r.TLS.PeerCertificates[0]
	sum := sha1.Sum(pc.Raw)
	thumbprint = strings.ToLower(hex.EncodeToString(sum[:]))
	subject = pc.Subject.String()
	issuer = pc.Issuer.String()
	notbefore = pc.NotBefore.UTC().Format(time.RFC3339)
	notafter = pc.NotAfter.UTC().Format(time.RFC3339)
	return thumbprint, subject, issuer, notbefore, notafter
}

// publicKeyAlgorithm returns the algorithm name of a public key
// (RSA / ECDSA / Ed25519), or "UNKNOWN" for an unrecognized type.
func publicKeyAlgorithm(pub crypto.PublicKey) string {
	switch pub.(type) {
	case *rsa.PublicKey:
		return "RSA"
	case *ecdsa.PublicKey:
		return "ECDSA"
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return "UNKNOWN"
	}
}

// marshalPublicKeyPEM encodes a public key as a PEM "PUBLIC KEY" (DER
// SubjectPublicKeyInfo). Returns "" if the encoding fails.
func marshalPublicKeyPEM(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// clientPublicKeyInfo returns the public key (PEM "PUBLIC KEY") and the algorithm
// of the first client certificate presented by the node at TLS. It is the key of
// the CURRENT certificate. Returns ("","") if no certificate was presented
// (e.g. plain HTTP) or if the key cannot be encoded.
func clientPublicKeyInfo(r *http.Request) (publicKey, algorithm string) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", ""
	}
	pub := r.TLS.PeerCertificates[0].PublicKey
	return marshalPublicKeyPEM(pub), publicKeyAlgorithm(pub)
}

// parsePublicKeyField interprets the "PublicKey" field of a CertificateInformation
// (specified as base64, §3.12) and returns the public key in PEM + the algorithm.
// Also tolerates a raw DER not base64-encoded. Returns ("","") if the field is
// empty or unusable (in which case the caller keeps the existing value).
func parsePublicKeyField(value string) (publicKey, algorithm string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ""
	}
	// The LCM "PublicKey" field has the form "<base64>;<OID-algorithm>"
	// (e.g. "MIIBCgKCAQEA...QIDAQAB;1.2.840.113549.1.1.1" for RSA). The type of
	// the base64 part depends on the algorithm: for RSA it is an RSAPublicKey
	// PKCS#1 (SEQUENCE { INTEGER modulus, INTEGER exponent }), not a
	// SubjectPublicKeyInfo. We isolate the part before the ';', base64-decode it
	// (fall back to raw DER on failure), then try in turn
	// SubjectPublicKeyInfo (PKIX, EC/Ed25519) and RSAPublicKey (PKCS#1, RSA).
	payload := value
	if i := strings.IndexByte(value, ';'); i >= 0 {
		payload = value[:i]
	}
	der, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		// Not base64: try to interpret it as raw DER.
		der = []byte(payload)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err == nil {
		return marshalPublicKeyPEM(pub), publicKeyAlgorithm(pub)
	}
	if rsaPub, rsaErr := x509.ParsePKCS1PublicKey(der); rsaErr == nil {
		return marshalPublicKeyPEM(rsaPub), publicKeyAlgorithm(rsaPub)
	}
	return "", ""
}

// verifyNodeCertBinding verifies that the presented client certificate belongs to
// the agent identified by agentId (cert → node identity binding). It is the
// complement of the DSC middleware's global "known thumbprint" filter: here we
// guarantee the caller really is the node it claims to be, and not another
// registered agent that presents any known thumbprint.
//
// If client certificate validation is disabled, the deployment has explicitly
// opted out of mTLS identity (alert emitted at boot): we do not block on the
// certificate itself. If it is enabled but no certificate is presented (e.g.
// plain HTTP), we fail closed because the identity cannot be established.
//
// A soft-deleted (trashed) agent is rejected unconditionally, before any report
// is processed, regardless of the client-certificate mode. Trashing an agent is
// a lifecycle revocation: it must no longer be able to submit reports or pull
// configuration. A trashed node that still reaches the server (zombie LCM, a
// certificate still present on the host, or an operator mistake) is refused and
// surfaces a security notification so the operator is alerted that the node is
// still trying to communicate.
func verifyNodeCertBinding(r *http.Request, dbConn *sql.DB, agentId string) (bool, string) {
	// Lifecycle check first: a soft-deleted agent cannot interact with the server
	// even when client-certificate validation is disabled.
	if dbConn != nil && agentId != "" {
		softDeleted, err := agentIsSoftDeleted(dbConn, agentId)
		if err != nil {
			// Fail closed: a node that may be in the trash must not go further.
			logs.Errorf("[DSC][AUTH] Failed to check soft-delete state for agentId=%q: %v", agentId, err)
			return false, "the state of the agent could not be read"
		}
		if softDeleted {
			_ = notifySoftDeletedAgentContact(dbConn, agentId)
			return false, "agent is soft-deleted"
		}
	}

	if config.Current == nil || !config.Current.DSCPullServer.ClientCertValidationEnabled() {
		return true, ""
	}
	presented := clientCertThumbprint(r)
	if presented == "" {
		return false, "no client certificate presented"
	}
	var registered string
	if err := dbConn.QueryRow(
		`SELECT certificate_thumbprint FROM agents WHERE agent_id = ? AND deleted_at IS NULL`, agentId,
	).Scan(&registered); err != nil {
		return false, "unknown agent or missing certificate"
	}
	// Compare case-insensitively: registered thumbprints were historically stored
	// in uppercase (the raw DSC registration Thumbprint), while clientCertThumbprint
	// always returns lowercase. Exact equality would reject pre-existing nodes.
	if !strings.EqualFold(registered, presented) {
		return false, "client certificate does not match node"
	}
	// The presented certificate is indeed the node's current certificate (its
	// thumbprint == the registered one): we opportunistically resync the DER so
	// it stays consistent with the thumbprint after a certificate rotation.
	// Otherwise certificate_der would remain the OLD certificate until the node
	// does a full re-enrollment, and the compiler would refuse to inject the
	// credential (anonymous MOF).
	refreshAgentCertificateDER(dbConn, agentId, clientCertificateDER(r))
	return true, ""
}

// refreshAgentCertificateDER resyncs agents.certificate_der with the certificate
// presented at TLS if, and only if, the stored value differs. The presented
// certificate was just validated (thumbprint == certificate_thumbprint), so it is
// indeed the node's current certificate. Minimal write: we only touch the
// database when the DER changes (e.g. after a rotation), not on every request.
func refreshAgentCertificateDER(dbConn *sql.DB, agentId, presentedDER string) {
	if dbConn == nil || agentId == "" || presentedDER == "" {
		return
	}
	var storedDER sql.NullString
	if err := dbConn.QueryRow(`SELECT certificate_der FROM agents WHERE agent_id = ?`, agentId).Scan(&storedDER); err != nil {
		// Missing column (older schema) or missing row: ignore.
		return
	}
	if storedDER.Valid && storedDER.String == presentedDER {
		return
	}
	if _, err := dbConn.Exec(`UPDATE agents SET certificate_der = ? WHERE agent_id = ?`, presentedDER, agentId); err != nil {
		logs.Errorf("[DSC][CERT] Error refreshing agent certificate DER: %v (agentId=%s)", err, agentId)
		return
	}
	// First contact with a new certificate: its MOF can now be encrypted for it.
	// An empty stored value is only filled in: the certificate did not change.
	recompileForCertificate(dbConn, agentId, storedDER.String != "")
}

// agentIsSoftDeleted reports whether the agent row exists and has been moved to
// the trash (deleted_at is set). It returns (false, nil) when the agent is
// unknown or not deleted. The COUNT form is driver-agnostic (works for both
// SQLite and MSSQL deleted_at columns).
func agentIsSoftDeleted(dbConn *sql.DB, agentId string) (bool, error) {
	var deleted int
	if err := dbConn.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NOT NULL`, agentId).Scan(&deleted); err != nil {
		return false, err
	}
	return deleted > 0, nil
}

// notifySoftDeletedAgentContact records (or bumps) a security notification so the
// operator is told that a soft-deleted agent is still attempting to communicate
// with the server. Best-effort: a failure to record the notification never
// blocks the request (which is already being rejected).
func notifySoftDeletedAgentContact(dbConn *sql.DB, agentId string) error {
	driver := ""
	if config.Current != nil {
		driver = config.Current.Database.Driver
	}
	details := fmt.Sprintf("soft-deleted agent attempted communication: agent_id=%s", agentId)
	return store.InsertOrBumpSecurityNotification(dbConn, driver, "agent.deleted.communication", agentId, "", "medium", details, time.Now().UTC())
}
