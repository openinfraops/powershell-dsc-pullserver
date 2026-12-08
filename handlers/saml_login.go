package handlers

import (
	"net/http"
	"log"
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
		var userId int
		var isActiveBool bool
		// Only match SAML-origin accounts. A local (or any non-SAML) account
		// that happens to share the same e-mail must NEVER be matched or have
		// its role overwritten by a SAML login — otherwise a SAML user whose
		// e-mail collides with a local account (e.g. the break-glass
		// administrator) would get a session on that account and change its
		// role to the SAML-derived one (identity confusion / role takeover).
		// The local password login path already refuses source='saml'; here we
		// mirror that by refusing to match non-SAML accounts.
		source := "saml"
		err := dbConn.QueryRow("SELECT id, is_active FROM users WHERE email = ? AND source = ?", email, source).Scan(&userId, &isActiveBool)
		if err == sql.ErrNoRows {
			// No SAML account for this e-mail. Create one. If another account
			// (local, or any other source) already owns this e-mail, the
			// UNIQUE constraint on users.email makes the INSERT fail — we must
			// NOT fall back to that account, so we deny access instead.
			log.Printf("[SAML] Creating new user: %s %s <%s> (role: %s)", firstName, lastName, email, role)
			_, err := dbConn.Exec("INSERT INTO users (first_name, last_name, email, password_hash, is_active, last_logon_date, source, role) VALUES (?, ?, ?, '', 1, ?, 'saml', ?)", firstName, lastName, email, time.Now().Format("2006-01-02 15:04:05"), role)
			if err != nil {
				// The e-mail is already owned by a non-SAML account (UNIQUE
				// constraint). Explicitly deny: never open a session on the
				// colliding account nor touch its role.
				log.Printf("[SAML] Denied: e-mail %s already belongs to a non-SAML account: %v", email, err)
				http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
				return
			}
		} else if err != nil && err != sql.ErrNoRows {
			log.Printf("[SAML] DB error: %v", err)
			http.Error(w, "DB error", http.StatusInternalServerError)
			return
		} else if !isActiveBool {
			// Inactive account: deny access and redirect with a message
			log.Printf("[SAML] Account inactive for %s", email)
			http.Redirect(w, r, "/web/login?error=blocked", http.StatusFound)
			return
		} else {
			// SAML account already exists: update the last logon date and its
			// role from the SAML-derived value. This is safe here because the
			// account is guaranteed to be source='saml' (see the query above).
			if err := db.UpdateLastLogon(dbConn, userId); err != nil {
				log.Printf("[SAML] Error updating last_logon_date: %v", err)
			}
			if err := db.UpdateRole(dbConn, userId, role); err != nil {
				log.Printf("[SAML] Error updating role: %v", err)
			}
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
