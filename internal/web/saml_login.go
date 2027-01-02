package web

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	samlsp "github.com/crewjam/saml/samlsp"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/api"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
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
// assertion Subject/NameID, but only when its format is stable: persistent, or a
// mutable format (emailAddress/unspecified/empty) when the operator has explicitly
// allowed it (allowMutable, dsc_settings.saml_allow_mutable_nameid). A transient
// or entity NameID is re-issued per login and would break the binding, so it is
// rejected (fail-closed) to avoid re-binding a different value on every login.
func resolveSamlFederatedSubject(appCfg *config.AppConfig, session samlsp.Session, attrMap samlsp.Attributes, allowMutable bool) (subject, format string, ok bool, reason string) {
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
	if !auth.IsStableSAMLNameIDFormat(nameID.Format, allowMutable) {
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

// samlLoginFlow carries the request-derived state of a SAML login so the
// handler body can be decomposed into focused steps (F23: pure extraction, no
// logic change).
type samlLoginFlow struct {
	w             http.ResponseWriter
	r             *http.Request
	dbConn        *sql.DB
	appCfg        *config.AppConfig
	email         string
	firstName     string
	lastName      string
	role          string
	issuer        string
	subject       string
	subjectFormat string
	userId        int
}

// extractIdentity resolves the attributes, group-derived role, e-mail and the
// immutable federated identity (issuer + subject). It writes a response and
// returns false when the identity cannot be resolved.
func (f *samlLoginFlow) extractIdentity() bool {
	w := f.w
	r := f.r
	attributesIface := samlsp.SessionFromContext(r.Context())

	var email, firstName, lastName, role string
	if attributesIface == nil {
		slog.Info("[SAML] No SAML session attributes found in context")
		http.Error(w, "SAML session missing", http.StatusForbidden)
		return false
	}
	attributes, ok := attributesIface.(samlsp.SessionWithAttributes)
	if !ok {
		slog.Info("[SAML] SessionFromContext is not SessionWithAttributes")
		http.Error(w, "SAML session invalid", http.StatusForbidden)
		return false
	}
	attrMap := attributes.GetAttributes()
	if vals, ok := attrMap[f.appCfg.SAML.UserMapping.Email]; ok && len(vals) > 0 {
		email = vals[0]
	}
	if vals, ok := attrMap[f.appCfg.SAML.UserMapping.GivenName]; ok && len(vals) > 0 {
		firstName = vals[0]
	}
	if vals, ok := attrMap[f.appCfg.SAML.UserMapping.Sn]; ok && len(vals) > 0 {
		lastName = vals[0]
	}
	// SAML group extraction and role assignment
	groupAttr := f.appCfg.SAML.GroupMapping.Attribute
	adminValue := f.appCfg.SAML.GroupMapping.AdminValue
	userValue := f.appCfg.SAML.GroupMapping.UserValue
	isAdmin := false
	isUser := false
	if groupAttr != "" {
		if groupVals, ok := attrMap[groupAttr]; ok && len(groupVals) > 0 {
			for _, g := range groupVals {
				if g == adminValue {
					isAdmin = true
					slog.Info(fmt.Sprintf("[SAML] User is in admin group: %s", g))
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
		return false
	}

	if email == "" {
		slog.Warn("[SAML] No email found in SAML assertions, access denied")
		http.Error(w, "Missing SAML email", http.StatusForbidden)
		return false
	}
	// Immutable federated identity: the validated IdP issuer (recorded at
	// startup from the fetched metadata) plus a STABLE subject. This â€” never
	// the mutable e-mail â€” identifies the SAML principal and the account it is
	// bound to.
	issuer := auth.SamlIdPIssuer()
	// SEC4/F15: read the operator's escape hatch for mutable NameID formats
	// once for this request; a mutable (email/unspecified/empty) NameID is
	// only accepted when the operator explicitly allowed it.
	allowMutableNameID := store.SamlAllowMutableNameID(f.dbConn)
	subject, subjectFormat, subjectOK, subjectReason := resolveSamlFederatedSubject(f.appCfg, attributesIface, attrMap, allowMutableNameID)
	if issuer == "" {
		subjectReason = "IdP issuer is not initialized"
	}
	if issuer == "" || !subjectOK {
		// Without a verifiable immutable federated identifier we refuse to
		// bind the principal (fail-closed): falling back to the mutable
		// e-mail would re-open the identity-rewriting vulnerability.
		slog.Warn(fmt.Sprintf("[SAML] Missing immutable federated identity (issuer=%q subject=%q reason=%q); access denied", issuer, subject, subjectReason))
		http.Error(w, "SAML federated identity missing", http.StatusForbidden)
		return false
	}
	// SEC4/F15: when the binding relies on a mutable NameID format (the
	// operator's escape hatch), warn on every login and audit the first one so
	// the operator knows the IdP should be migrated to persistent.
	if auth.IsMutableSAMLNameIDFormat(subjectFormat) {
		slog.Warn(fmt.Sprintf("[WARN][SAML] Login accepted a mutable NameID format (%s) for subject %q; switch the IdP to persistent or configure user_mapping.subject", subjectFormat, subject))
		_ = store.InsertAuditIfAbsent(f.dbConn, f.appCfg.Database.Driver, email, "saml.login.mutable_nameid", "user",
			"SAML login accepted a mutable NameID format ("+subjectFormat+")", auth.ClientIP(r, f.appCfg.WebUI.TrustedProxies))
	}
	f.email = email
	f.firstName = firstName
	f.lastName = lastName
	f.role = role
	f.issuer = issuer
	f.subject = subject
	f.subjectFormat = subjectFormat
	return true
}

// bindOrProvision resolves the bound account: it binds / refreshes / provisions a
// SAML user against the immutable (issuer, subject) federated identity. It writes
// a response and returns false when the login must be denied.
func (f *samlLoginFlow) bindOrProvision() bool {
	dbConn := f.dbConn
	userId, isActiveBool, err := store.GetSamlUserByFederation(dbConn, f.issuer, f.subject)
	if err == sql.ErrNoRows {
		id, ok := f.handleNoBoundAccount()
		if !ok {
			return false
		}
		f.userId = id
		return true
	}
	if err != nil {
		slog.Error(fmt.Sprintf("[SAML] DB error: %v", err))
		http.Error(f.w, "DB error", http.StatusInternalServerError)
		return false
	}
	if !isActiveBool {
		// Inactive account: deny access and redirect with a message
		slog.Warn(fmt.Sprintf("[SAML] Account inactive for %s", f.email))
		http.Redirect(f.w, f.r, "/web/login?error=blocked", http.StatusFound)
		return false
	}
	if !f.refreshBoundAccount(userId) {
		return false
	}
	f.userId = userId
	return true
}

// handleNoBoundAccount handles the case where no account is bound to the
// immutable federated identity: it either switches an eligible legacy account
// (lax mode), captures the pending subject for the admin migration path
// (fail-closed default), or auto-provisions a new SAML account.
func (f *samlLoginFlow) handleNoBoundAccount() (int, bool) {
	w := f.w
	r := f.r
	dbConn := f.dbConn
	driverName := f.appCfg.Database.Driver
	email := f.email
	firstName := f.firstName
	lastName := f.lastName
	role := f.role
	issuer := f.issuer
	subject := f.subject
	subjectFormat := f.subjectFormat
	legacySwitched := false
	var userId int
	if legacyId, lerr := store.GetLegacySamlUserByEmail(dbConn, email); lerr == nil {
		if f.appCfg.SAML.LaxMode {
			// LAX MODE (opt-in, saml.lax_mode=true): instead of failing
			// closed, auto-bind this ELIGIBLE legacy account (not yet bound
			// to a stable identity) to the current stable federated identity
			// and let the session proceed. Every switch is audited.
			if perr := store.PromoteSamlBinding(dbConn, int64(legacyId), issuer, subject, subjectFormat); perr != nil {
				slog.Error(fmt.Sprintf("[SAML][LAX] Failed to auto-bind legacy account id=%d: %v; denying", legacyId, perr))
				_ = store.InsertAudit(dbConn, driverName, email, "saml.migration.switch_failed", "user",
					"Lax mode auto-bind failed for legacy SAML account (issuer: "+issuer+")", auth.ClientIP(r, f.appCfg.WebUI.TrustedProxies))
				http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
				return 0, false
			}
			userId = legacyId
			legacySwitched = true
			// Refresh the mutable profile and last-logon (as for any bound
			// account) and audit the switch plus any role change.
			var prevRole string
			prevRoleErr := dbConn.QueryRow(`SELECT role FROM users WHERE id = ?`, userId).Scan(&prevRole)
			if uerr := store.UpdateSamlUserProfile(dbConn, userId, email, firstName, lastName, role); uerr != nil {
				slog.Error(fmt.Sprintf("[SAML][LAX] Error updating profile after switch: %v", uerr))
				f.denyProfileRefresh(userId)
				return 0, false
			} else if prevRoleErr == nil && prevRole != role {
				_ = store.InsertAudit(dbConn, driverName, email, "update", "user", "Updated SAML user role (lax switch): "+prevRole+" -> "+role, auth.ClientIP(r, f.appCfg.WebUI.TrustedProxies))
			}
			_ = store.InsertAudit(dbConn, driverName, email, "saml.migration.switched", "user",
				"Lax mode auto-bound legacy SAML account to immutable identity (issuer: "+issuer+", subject: "+subject+")", auth.ClientIP(r, f.appCfg.WebUI.TrustedProxies))
			slog.Info(fmt.Sprintf("[SAML][LAX] Legacy SAML account id=%d (email=%s) auto-bound to subject=%q; session allowed", legacyId, email, subject))
		} else {
			// Fail-closed (default): never bind by e-mail. Consolidate the
			// stable subject into the pending columns and deny; an admin
			// promotes it once via migrate-saml-account.
			if capErr := store.CaptureSamlPendingSubject(dbConn, legacyId, subject, subjectFormat); capErr != nil {
				slog.Error(fmt.Sprintf("[SAML][MIGRATE] Error capturing pending subject for legacy account id=%d: %v", legacyId, capErr))
			} else {
				_ = store.InsertAudit(dbConn, driverName, email, "saml.migration.captured", "user",
					"Captured stable SAML subject for legacy account (issuer: "+issuer+"); login denied pending admin migration", auth.ClientIP(r, f.appCfg.WebUI.TrustedProxies))
			}
			slog.Warn(fmt.Sprintf("[SAML] Legacy SAML account id=%d owns e-mail %s and is not bound to a stable identity; denying login pending admin migration", legacyId, email))
			http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
			return 0, false
		}
	} else if lerr != sql.ErrNoRows {
		slog.Error(fmt.Sprintf("[SAML] DB error: %v", lerr))
		http.Error(w, "DB error", http.StatusInternalServerError)
		return 0, false
	}
	// No legacy account owns the e-mail: auto-provision a NEW SAML account.
	// If another account owns the e-mail (local, or a differently bound SAML
	// account) the UNIQUE constraint makes the INSERT fail â€” fail closed
	// rather than open a session on that account or touch its role. Skipped
	// when lax mode already switched an eligible legacy account above.
	if !legacySwitched {
		slog.Info(fmt.Sprintf("[SAML] No account bound to federated identity (issuer=%q subject=%q); creating new user: %s %s <%s> (role: %s)", issuer, subject, firstName, lastName, email, role))
		newId, cerr := store.CreateSamlUser(dbConn, issuer, subject, subjectFormat, email, firstName, lastName, role)
		if cerr != nil {
			slog.Warn(fmt.Sprintf("[SAML] Denied: e-mail %s already belongs to another account (or create failed): %v", email, cerr))
			http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
			return 0, false
		}
		userId = int(newId)
		// Audit: a SAML auto-provisioned account is a documented "create
		// user" event. Attribute it to the federated user's own e-mail
		// (self-service creation) and record non-secret details.
		_ = store.InsertAudit(dbConn, driverName, email, "create", "user", "Created SAML user: "+email+" (role: "+role+", issuer: "+issuer+")", auth.ClientIP(r, f.appCfg.WebUI.TrustedProxies))
	}
	return userId, true
}

// refreshBoundAccount refreshes the mutable profile (e-mail, names, role) from
// the current assertion for an already-bound account, and audits a role change
// only when it is actually detected. When the refresh fails (the asserted e-mail
// belongs to another account, database error) the login is denied: the account
// would keep a role the IdP may have withdrawn.
func (f *samlLoginFlow) refreshBoundAccount(userId int) bool {
	dbConn := f.dbConn
	driverName := f.appCfg.Database.Driver
	email := f.email
	firstName := f.firstName
	lastName := f.lastName
	role := f.role
	var prevRole string
	prevRoleErr := dbConn.QueryRow(`SELECT role FROM users WHERE id = ?`, userId).Scan(&prevRole)
	if err := store.UpdateSamlUserProfile(dbConn, userId, email, firstName, lastName, role); err != nil {
		slog.Error(fmt.Sprintf("[SAML] Error updating profile: %v", err))
		f.denyProfileRefresh(userId)
		return false
	} else if prevRoleErr == nil && prevRole != role {
		_ = store.InsertAudit(dbConn, driverName, email, "update", "user", "Updated SAML user role: "+prevRole+" -> "+role, auth.ClientIP(f.r, f.appCfg.WebUI.TrustedProxies))
	}
	return true
}

// denyProfileRefresh refuses a login whose profile could not be recorded.
func (f *samlLoginFlow) denyProfileRefresh(userId int) {
	_ = store.InsertAudit(f.dbConn, f.appCfg.Database.Driver, f.email, "login.failed", "user",
		fmt.Sprintf("SAML login denied: the asserted profile (e-mail %s) could not be recorded on account id=%d", f.email, userId), auth.ClientIP(f.r, f.appCfg.WebUI.TrustedProxies))
	http.Redirect(f.w, f.r, "/web/login?error=deny", http.StatusFound)
}

// issueSession enforces the CURRENT runtime SAML enabled state, then mints and
// sets the application JWT cookie and redirects to the console.
func (f *samlLoginFlow) issueSession() bool {
	w := f.w
	r := f.r
	// Fail-closed: enforce the CURRENT enabled state immediately before issuing
	// the application JWT. If an administrator disabled SAML at runtime, no
	// session may be minted even if an assertion was accepted by a middleware
	// captured before the change (runtime revocation).
	if !f.appCfg.SAML.Enabled {
		slog.Warn("[SAML] SAML is disabled; refusing to issue a session")
		http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
		return false
	}

	// Same idle lifetime / absolute maximum as the password login (item 7). The
	// session belongs to the resolved account id, never to the asserted e-mail.
	token, err := auth.OpenSession(f.dbConn, store.SessionAccount{UserID: int64(f.userId), Email: f.email, Role: f.role}, auth.LoginProof{SAMLIssuer: f.issuer}, f.appCfg)
	if errors.Is(err, store.ErrAccountChanged) {
		http.Redirect(w, r, "/web/login?error=deny", http.StatusFound)
		return false
	}
	if err != nil {
		slog.Error(fmt.Sprintf("[SAML] Error opening the session: %v", err))
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return false
	}
	// Recorded once the session is open, so a refused login does not count.
	if err := store.UpdateLastLogon(f.dbConn, f.userId, auth.ClientIP(r, f.appCfg.WebUI.TrustedProxies)); err != nil {
		slog.Error(fmt.Sprintf("[SAML] Error updating last_logon_date: %v", err))
	}
	api.SetJWTCookie(w, token.Signed, token.Expires)
	http.Redirect(w, r, "/web", http.StatusFound)
	return true
}

// SAMLLoginHandler handles SAML login, user mapping, and JWT issuance
func SAMLLoginHandler(dbConn *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		appCfg := config.Current
		if appCfg == nil {
			slog.Error("[REGISTER][CONFIG] Error loading config: config.Current is nil")
			http.Error(w, "Server configuration error: unable to load config", http.StatusInternalServerError)
			return
		}
		f := &samlLoginFlow{w: w, r: r, dbConn: dbConn, appCfg: appCfg}
		if !f.extractIdentity() {
			return
		}
		if !f.bindOrProvision() {
			return
		}
		if !f.issueSession() {
			return
		}
	}
}
