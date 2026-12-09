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
	samlsp "github.com/crewjam/saml/samlsp"
	jwt "github.com/golang-jwt/jwt/v5"
)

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
		// startup from the fetched metadata) plus the assertion Subject/NameID.
		// This — never the mutable e-mail — identifies the SAML principal and
		// the account it is bound to. Binding by e-mail would let a different
		// principal reuse a former principal's account when the IdP reassigns an
		// e-mail or lets a user control that claim (mutable-email binding).
		issuer := auth.SamlIdPIssuer()
		subject := ""
		if sid, ok := attributesIface.(samlsp.SessionWithSAMLNameID); ok {
			if nameID, ok := sid.GetSAMLNameID(); ok {
				subject = strings.TrimSpace(nameID.Value)
			}
		}
		if issuer == "" || subject == "" {
			// Without a verifiable immutable federated identifier we refuse to
			// bind the principal (fail-closed): falling back to the mutable
			// e-mail would re-open the identity-rewriting vulnerability.
			log.Printf("[SAML] Missing immutable federated identity (issuer=%q subject=%q); access denied", issuer, subject)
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
				if err := db.BindSamlUserFederation(dbConn, driverName, legacyId, issuer, subject, email, firstName, lastName, role); err != nil {
					log.Printf("[SAML] Error binding federated identity: %v", err)
					http.Error(w, "DB error", http.StatusInternalServerError)
					return
				}
				userId = legacyId
				if err := db.UpdateLastLogon(dbConn, userId); err != nil {
					log.Printf("[SAML] Error updating last_logon_date: %v", err)
				}
			} else if lerr == sql.ErrNoRows {
				// No legacy account to migrate. Create a new one. If the e-mail
				// is already owned by another account (local, or a differently
				// bound SAML account) the UNIQUE constraint on users.email makes
				// the INSERT fail — we must NOT fall back to that account, so we
				// deny access instead.
				log.Printf("[SAML] Creating new user: %s %s <%s> (role: %s)", firstName, lastName, email, role)
				newId, cerr := db.CreateSamlUser(dbConn, driverName, issuer, subject, email, firstName, lastName, role)
				if cerr != nil {
					log.Printf("[SAML] Denied: e-mail %s already belongs to another account: %v", email, cerr)
					http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
					return
				}
				userId = int(newId)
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
			if err := db.UpdateSamlUserProfile(dbConn, driverName, userId, email, firstName, lastName, role); err != nil {
				log.Printf("[SAML] Error updating profile: %v", err)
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
