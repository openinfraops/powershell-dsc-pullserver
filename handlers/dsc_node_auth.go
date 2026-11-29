package handlers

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

	"go-dsc-pull/internal/global"
	"go-dsc-pull/internal/logs"
)

// clientCertThumbprint renvoie l'empreinte SHA-1 (hex, minuscule) du premier
// certificat client présenté par le nœud, ou "" si aucun certificat n'a été
// présenté (par ex. en HTTP clair).
func clientCertThumbprint(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	sum := sha1.Sum(r.TLS.PeerCertificates[0].Raw)
	return strings.ToLower(hex.EncodeToString(sum[:]))
}

// clientCertificateDER renvoie le certificat client (DER) présenté par le nœud
// lors du handshake TLS, encodé en base64 standard (une ligne), ou "" si aucun
// certificat n'a été présenté. Ce DER est le certificat COURANT du nœud (celui
// dont la clé privée est détenue par le nœud), utilisé par le serveur pour
// reconstituer un .cer afin que DSC chiffre les credentials dans le MOF.
func clientCertificateDER(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(r.TLS.PeerCertificates[0].Raw)
}

// clientCertInfo renvoie l'identité complète du certificat client présenté au
// TLS (empreinte SHA-1 hex minuscule, subject, issuer, NotBefore, NotAfter).
// C'est la source de vérité du certificat COURANT du nœud : l'empreinte vaut
// sha1(raw), ce qui garantit la cohérence avec certificate_der et
// certificate_public_key (tous dérivés du même certificat). Renvoie des chaînes
// vides si aucun certificat n'a été présenté (ex. HTTP clair).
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

// publicKeyAlgorithm renvoie le nom de l'algorithme d'une clé publique
// (RSA / ECDSA / Ed25519), ou "UNKNOWN" pour un type non reconnu.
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

// marshalPublicKeyPEM encode une clé publique en PEM "PUBLIC KEY" (DER
// SubjectPublicKeyInfo). Renvoie "" si l'encodage échoue.
func marshalPublicKeyPEM(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// clientPublicKeyInfo renvoie la clé publique (PEM "PUBLIC KEY") et l'algorithme
// du premier certificat client présenté par le nœud au TLS. C'est la clé du
// certificat COURANT. Renvoie ("","") si aucun certificat n'a été présenté
// (ex. HTTP clair) ou si la clé n'est pas encodable.
func clientPublicKeyInfo(r *http.Request) (publicKey, algorithm string) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", ""
	}
	pub := r.TLS.PeerCertificates[0].PublicKey
	return marshalPublicKeyPEM(pub), publicKeyAlgorithm(pub)
}

// parsePublicKeyField interprète le champ "PublicKey" d'un CertificateInformation
// (spécifié en base64, §3.12) et renvoie la clé publique en PEM + l'algorithme.
// Tolère aussi un DER brut non encodé en base64. Renvoie ("","") si le champ est
// vide ou non exploitable (auquel cas l'appelant conserve la valeur existante).
func parsePublicKeyField(value string) (publicKey, algorithm string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ""
	}
	// Le champ "PublicKey" du LCM est de la forme "<base64>;<OID-algorithme>"
	// (ex. "MIIBCgKCAQEA...QIDAQAB;1.2.840.113549.1.1.1" pour RSA). Le type de
	// la partie base64 dépend de l'algorithme : pour RSA c'est un RSAPublicKey
	// PKCS#1 (SEQUENCE { INTEGER modulus, INTEGER exponent }), et non un
	// SubjectPublicKeyInfo. On isole la partie avant le ';', on base64-décode
	// (repli en DER brut si échec), puis on essaie successivement
	// SubjectPublicKeyInfo (PKIX, EC/Ed25519) et RSAPublicKey (PKCS#1, RSA).
	payload := value
	if i := strings.IndexByte(value, ';'); i >= 0 {
		payload = value[:i]
	}
	der, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		// Pas du base64 : on tente de l'interpréter comme du DER brut.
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

// verifyNodeCertBinding vérifie que le certificat client présenté correspond à
// l'agent identifié par agentId (liaison identité cert → nœud). C'est le
// complément du filtre global « empreinte connue » du middleware DSC : ici on
// garantit que l'appelant est bien LE nœud qu'il prétend être, et pas un autre
// agent enregistré qui présenterait n'importe quelle empreinte connue.
//
// Si la validation de certificat client est désactivée, le déploiement a
// explicitement renoncé à l'identité mTLS (alerte émise au boot) : on ne bloque
// pas. Si elle est activée mais qu'aucun certificat n'est présenté (ex. HTTP
// clair), on ferme (fail-closed) car l'identité ne peut pas être établie.
func verifyNodeCertBinding(r *http.Request, dbConn *sql.DB, agentId string) (bool, string) {
	if global.AppConfig == nil || !global.AppConfig.DSCPullServer.EnableClientCertValidation {
		return true, ""
	}
	presented := clientCertThumbprint(r)
	if presented == "" {
		return false, "no client certificate presented"
	}
	var registered string
	if err := dbConn.QueryRow(
		`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, agentId,
	).Scan(&registered); err != nil {
		return false, "unknown agent or missing certificate"
	}
	// Compare case-insensitively: registered thumbprints were historically stored
	// in uppercase (the raw DSC registration Thumbprint), while clientCertThumbprint
	// always returns lowercase. Exact equality would reject pre-existing nodes.
	if !strings.EqualFold(registered, presented) {
		return false, "client certificate does not match node"
	}
	// Le certificat présenté est bien le certificat courant du nœud (son
	// empreinte == celle enregistrée) : on resynchronise opportunément le DER
	// afin qu'il reste cohérent avec l'empreinte après une rotation de
	// certificat. Sans cela, certificate_der resterait l'ANCIEN certificat tant
	// que le nœud ne fait pas un ré-enrôlement complet, et le compilateur
	// refuserait d'injecter le credential (MOF anonyme).
	refreshAgentCertificateDER(dbConn, agentId, clientCertificateDER(r))
	return true, ""
}

// refreshAgentCertificateDER resynchronise agents.certificate_der avec le
// certificat présenté au TLS si, et seulement si, la valeur stockée diffère.
// Le certificat présenté vient d'être validé (empreinte == certificate_thumbprint),
// il est donc bien le certificat courant du nœud. Écriture minimale : on ne
// touche la base que lorsque le DER change (ex. après une rotation), pas à
// chaque requête.
func refreshAgentCertificateDER(dbConn *sql.DB, agentId, presentedDER string) {
	if dbConn == nil || agentId == "" || presentedDER == "" {
		return
	}
	var storedDER sql.NullString
	if err := dbConn.QueryRow(`SELECT certificate_der FROM agents WHERE agent_id = ?`, agentId).Scan(&storedDER); err != nil {
		// Colonne absente (schéma antérieur) ou ligne absente : on ignore.
		return
	}
	if storedDER.Valid && storedDER.String == presentedDER {
		return
	}
	if _, err := dbConn.Exec(`UPDATE agents SET certificate_der = ? WHERE agent_id = ?`, presentedDER, agentId); err != nil {
		_ = logs.WriteLogFile(fmt.Sprintf("[ERROR][DSC][CERT] Error refreshing agent certificate DER: %v (agentId=%s)", err, agentId))
	}
}
