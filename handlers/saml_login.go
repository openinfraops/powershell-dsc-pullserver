package handlers

import (
	"net/http"
	"log"
	"strings"
	"time"
	"database/sql"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	samlsp "github.com/crewjam/saml/samlsp"
	jwt "github.com/golang-jwt/jwt/v5"
)

// samlSubjectFormatClaim is the binding format recorded when the federated
// identity is resolved from a configured, stable SAML claim (user_mapping.subject)
// rather than the assertion Subject/NameID. It is not a NameID format; it marks
// the binding as stable and claim-derived. It must equal db.samlSubjectFormatClaim.
const samlSubjectFormatClaim = "urn:openinfraops:saml:subject:claim"

// resolveSamlFederatedSubject returns the stable, immutable federated identity
// and the binding format to record, or ok=false with a reason when it cannot be
// determined. It prefers the configured user_mapping.subject claim (which lets an
// operator use a stable attribute such as objectidentifier when the IdP issues a
// transient/entity NameID). Without a configured claim it falls back to the
// assertion Subject/NameID, but only when its format is stable; a transient or
// entity NameID is re-issued per login and would break the binding, so it is
// rejected (fail-closed) to avoid re-binding a different value on every login.
func resolveSamlFederatedSubject(appCfg *schema.AppConfig, session samlsp.Session, attrMap samlsp.Attributes) (subject, format string, ok bool, reason string) {
	if appCfg.SAML.UserMapping.Subject != "" {
		v := strings.TrimSpace(firstAttr(attrMap, appCfg.SAML.UserMapping.Subject))
		if v == "" {
			return "", "", false, "configured user_mapping.subject claim is empty"
		}
		return v, samlSubjectFormatClaim, true, ""
	}
	sid, hasNameID := session.(samlsp.SessionWithSAMLNameID)
	if !hasNameID {
		return "", "", false, "no SAML Subject/NameID"
	}
	nameID, okNameID := sid.GetSAMLNameID()
	if !okNameID {
		return "", "", false, "SAML Subject/NameID missing"
	}
	if !auth.IsStableSAMLNameIDFormat(nameID.Format) {
		return "", "", false, "NameID format is not stable (" + nameID.Format + "); configure user_mapping.subject"
	}
	v := strings.TrimSpace(nameID.Value)
	if v == "" {
		return "", "", false, "SAML Subject/NameID value is empty"
	}
	return v, nameID.Format, true, ""
}

func firstAttr(attrMap samlsp.Attributes, key string) string {
	if vals, ok := attrMap[key]; ok && len(vals) > 0 {
		return vals[0]
	}
	return ""
}


// SAMLLoginHandler handles SAML login, user mapping, and JWT issuance
func SAMLLoginHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		   attributesIface := samlsp.SessionFromContext(r.Context())
		   appCfg := global.AppConfig
		   if appCfg == nil {
			   log.Printf("[REGISTER][CONFIG] Error loading config: global.AppConfig is nil")
			   http.Error(w, "Server configuration error: unable to load config", http.StatusInternalServerError)
			   return
		   }
		//log.Printf("[SAML] SAML session attributes: %+v", attributesIface[])
		var email, firstName, lastName, role string
		if attributesIface == nil {
			log.Printf("[SAML] No SAML session attributes found in context")
			http.Error(w, "SAML session missing", http.StatusForbidden)
			return
		}
		attributes, ok := attributesIface.(samlsp.SessionWithAttributes)
		if !ok {
			log.Printf("[SAML] SessionFromContext is not SessionWithAttributes")
			http.Error(w, "SAML session invalid", http.StatusForbidden)
			return
		}
		attrMap := attributes.GetAttributes()
		if vals, ok := attrMap[appCfg.SAML.UserMapping.Email]; ok && len(vals) > 0 {
			email = vals[0]
		}
		if vals, ok := attrMap[appCfg.SAML.UserMapping.GivenName]; ok && len(vals) > 0 {
			firstName = vals[0]
		}
		if vals, ok := attrMap[appCfg.SAML.UserMapping.Sn]; ok && len(vals) > 0 {
			lastName = vals[0]
		}
		// SAML group extraction and role assignment
		groupAttr := appCfg.SAML.GroupMapping.Attribute
		adminValue := appCfg.SAML.GroupMapping.AdminValue
		userValue := appCfg.SAML.GroupMapping.UserValue
		isAdmin := false
		isUser := false
		if groupAttr != "" {
			if groupVals, ok := attrMap[groupAttr]; ok && len(groupVals) > 0 {
				for _, g := range groupVals {
					if g == adminValue {
						isAdmin = true
						log.Printf("[SAML] User is in admin group: %s", g)
					}
					if g == userValue {
						isUser = true
					}
				}
			}
		}
		if isAdmin {
			role = "admin"
		} else if isUser {
			role = "user"
		} else {
			http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
			return
		}

		if email == "" {
			log.Printf("[SAML] No email found in SAML assertions, access denied")
			http.Error(w, "Missing SAML email", http.StatusForbidden)
			return
		}
		// Immutable federated identity: the validated IdP issuer (recorded at
		// startup from the fetched metadata) plus a STABLE subject. This — never
		// the mutable e-mail — identifies the SAML principal and the account it is
		// bound to. Binding by e-mail would let a different principal reuse a
		// former principal's account when the IdP reassigns an e-mail or lets a
		// user control that claim (mutable-email binding). The subject must be
		// stable across logins: a transient/entity NameID is re-issued on every
		// login, so it can never be used as an immutable identity (see
		// resolveSamlFederatedSubject).
		issuer := auth.SamlIdPIssuer()
		subject, subjectFormat, subjectOK, subjectReason := resolveSamlFederatedSubject(appCfg, attributesIface, attrMap)
		if issuer == "" {
			subjectReason = "IdP issuer is not initialized"
		}
		if issuer == "" || !subjectOK {
			// Without a verifiable immutable federated identifier we refuse to
			// bind the principal (fail-closed): falling back to the mutable
			// e-mail would re-open the identity-rewriting vulnerability.
			log.Printf("[SAML] Missing immutable federated identity (issuer=%q subject=%q reason=%q); access denied", issuer, subject, subjectReason)
			http.Error(w, "SAML federated identity missing", http.StatusForbidden)
			return
		}
		driverName := appCfg.Database.Driver
		userId, isActiveBool, err := db.GetSamlUserByFederation(dbConn, issuer, subject)
		if err == sql.ErrNoRows {
			// No SAML account bound to this federated identity. First try the
			// one-time migration bridge: a legacy SAML account (created before
			// the immutable binding existed) that holds this e-mail and has no
			// binding yet is migrated by attaching the identity to it. The
			// bridge is scoped to source='saml' AND unbound rows, so it can
			// never match a local account nor an already-bound account.
			legacyId, lerr := db.GetBindinglessSamlUserByEmail(dbConn, email)
			if lerr == nil {
				log.Printf("[SAML] Binding federated identity to legacy SAML account id=%d for %s", legacyId, email)
				if err := db.BindSamlUserFederation(dbConn, driverName, legacyId, issuer, subject, subjectFormat, email, firstName, lastName, role); err != nil {
					log.Printf("[SAML] Error binding federated identity: %v", err)
					http.Error(w, "DB error", http.StatusInternalServerError)
					return
				}
				userId = legacyId
				if err := db.UpdateLastLogon(dbConn, userId); err != nil {
					log.Printf("[SAML] Error updating last_logon_date: %v", err)
				}
			} else if lerr == sql.ErrNoRows {
				// No legacy account to migrate. Repair: a SAML account whose only
				// binding is an *unstable* one (a transient/entity NameID recorded
				// before this fix, re-issued on every login) cannot match the new
				// stable identity, so re-bind it by e-mail. This is gated on a
				// configured user_mapping.subject (the operator's assertion that
				// the identity claim and the e-mail key are trustworthy) and only
				// ever re-binds an account whose binding format is unstable — a
				// local account or an account already bound to a stable identity
				// can never be hijacked by e-mail.
				reboundId, rerr := db.RebindUnstableSamlUser(dbConn, driverName, email, issuer, subject, subjectFormat, firstName, lastName, role)
				switch {
				case rerr == nil:
					log.Printf("[SAML] Re-bound unstable SAML binding to stable identity for %s", email)
					userId = int(reboundId)
					if err := db.UpdateLastLogon(dbConn, userId); err != nil {
						log.Printf("[SAML] Error updating last_logon_date: %v", err)
					}
				case rerr == sql.ErrNoRows:
					// No unstable-bound account to repair. Create a new one. If
					// the e-mail is already owned by another account (local, or a
					// differently bound SAML account) the UNIQUE constraint on
					// users.email makes the INSERT fail — we must NOT fall back to
					// that account, so we deny access instead.
					log.Printf("[SAML] Creating new user: %s %s <%s> (role: %s)", firstName, lastName, email, role)
					newId, cerr := db.CreateSamlUser(dbConn, driverName, issuer, subject, subjectFormat, email, firstName, lastName, role)
					if cerr != nil {
						log.Printf("[SAML] Denied: e-mail %s already belongs to another account: %v", email, cerr)
						http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
						return
					}
					userId = int(newId)
					// Audit: a SAML auto-provisioned account is a documented
					// "create user" event. Attribute it to the federated user's
					// own e-mail (self-service creation) and record non-secret
					// details — there is no password/hash in this flow.
					_ = db.InsertAudit(dbConn, driverName, email, "create", "user", "Created SAML user: "+email+" (role: "+role+", issuer: "+issuer+")", r.RemoteAddr)
				default:
					log.Printf("[SAML] DB error: %v", rerr)
					http.Error(w, "DB error", http.StatusInternalServerError)
					return
				}
			} else {
				log.Printf("[SAML] DB error: %v", lerr)
				http.Error(w, "DB error", http.StatusInternalServerError)
				return
			}
		} else if err != nil {
			log.Printf("[SAML] DB error: %v", err)
			http.Error(w, "DB error", http.StatusInternalServerError)
			return
		} else if !isActiveBool {
			// Inactive account: deny access and redirect with a message
			log.Printf("[SAML] Account inactive for %s", email)
			http.Redirect(w, r, "/web/login?error=blocked", http.StatusFound)
			return
		} else {
			// Bound account exists: refresh the mutable profile (e-mail, names,
			// role) from the current assertion. The immutable binding is
			// unchanged. A profile failure (e.g. an e-mail UNIQUE collision) is
			// logged but does not break the federated login.
			// Audit the role (rights) change ONLY when it is actually detected,
			// so the every-login profile refresh does not flood the audit table.
			var prevRole string
			prevRoleErr := dbConn.QueryRow(`SELECT role FROM users WHERE id = ?`, userId).Scan(&prevRole)
			if err := db.UpdateSamlUserProfile(dbConn, driverName, userId, email, firstName, lastName, role); err != nil {
				log.Printf("[SAML] Error updating profile: %v", err)
			} else if prevRoleErr == nil && prevRole != role {
				_ = db.InsertAudit(dbConn, driverName, email, "update", "user", "Updated SAML user role: "+prevRole+" -> "+role, r.RemoteAddr)
			}
			if err := db.UpdateLastLogon(dbConn, userId); err != nil {
				log.Printf("[SAML] Error updating last_logon_date: %v", err)
			}
		}

		// Fail-closed: enforce the CURRENT enabled state immediately before
		// issuing the application JWT. If an administrator disabled SAML at
		// runtime, no session may be minted even if an assertion was accepted by
		// a middleware captured before the change (runtime revocation).
		if !appCfg.SAML.Enabled {
			log.Printf("[SAML] SAML is disabled; refusing to issue a session")
			http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
			return
		}

	secretValue := auth.ResolveJWTSecret(appCfg)
	if secretValue == "" {
		log.Printf("[SAML] Missing shared_secret in config")
		http.Error(w, "Server configuration error: missing shared_secret", http.StatusInternalServerError)
		return
	}
	secret := []byte(secretValue)
	expiresAt := time.Now().Add(60 * time.Minute).Unix()
		claims := jwt.MapClaims{
			"sub": email,
			"exp": expiresAt,
			"role": role,
			// Mark the session as SAML-derived and record the IdP issuer it was
			// minted under, so that disabling SAML or rotating the IdP trust can
			// revoke this session at request time (see SamlIssuedSessionRevoked).
			"src":         "saml",
			"saml_issuer": issuer,
		}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(secret)
	if err != nil {
		log.Printf("[SAML] Error generating JWT: %v", err)
		http.Error(w, "JWT error", http.StatusInternalServerError)
		return
	}
	setJWTCookie(w, signed, time.Unix(expiresAt, 0))
	http.Redirect(w, r, "/web", http.StatusFound)
	}
}
