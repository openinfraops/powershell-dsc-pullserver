package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"golang.org/x/crypto/bcrypt"
)

const samlPasswordMessage = "This account signs in with SAML: its password belongs to the identity provider"

// passwordAccount is what is needed to set the password of an account.
type passwordAccount struct {
	firstName, lastName, email, source, hash string
}

func (a passwordAccount) local() bool { return !strings.EqualFold(a.source, "saml") }

// readPasswordAccount answers 404 for an unknown account, and returns false on any error.
func readPasswordAccount(w http.ResponseWriter, r *http.Request, db *sql.DB, id any) (passwordAccount, bool) {
	var a passwordAccount
	err := db.QueryRow(`SELECT COALESCE(first_name, ''), COALESCE(last_name, ''), email, COALESCE(source, ''), password_hash FROM users WHERE id = ?`, id).
		Scan(&a.firstName, &a.lastName, &a.email, &a.source, &a.hash)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "User not found", http.StatusNotFound)
		return a, false
	}
	if err != nil {
		internalError(w, r, "password: read the account", err)
		return a, false
	}
	return a, true
}

// hashNewPassword checks a new password against the policy and returns its hash. It answers
// 400 with the rules that are not met, never with the password, and returns false.
func hashNewPassword(w http.ResponseWriter, r *http.Request, db *sql.DB, password string, a passwordAccount) (string, bool) {
	policy, err := store.ReadPasswordPolicy(db)
	if err != nil {
		internalError(w, r, "password: read the policy", err)
		return "", false
	}
	if unmet := policy.Check(password, a.firstName, a.lastName, a.email); len(unmet) > 0 {
		http.Error(w, "Password not accepted. It needs: "+strings.Join(unmet, "; "), http.StatusBadRequest)
		return "", false
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		internalError(w, r, "password: hash", err)
		return "", false
	}
	return string(hash), true
}

// ChangeUserPasswordHandler lets an administrator set the password of a local account.
func ChangeUserPasswordHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var req struct {
			NewPassword string `json:"new_password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.NewPassword == "" {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		account, ok := readPasswordAccount(w, r, db, id)
		if !ok {
			return
		}
		if !account.local() {
			http.Error(w, samlPasswordMessage, http.StatusConflict)
			return
		}
		hash, ok := hashNewPassword(w, r, db, req.NewPassword, account)
		if !ok {
			return
		}
		// The other sessions of the account end; the one making the change stays.
		keep := ""
		if s, reason := auth.ResolveSession(r, db, config.Current); reason == "" {
			keep = s.ID
		}
		if err := store.SetUserPassword(db, id, hash, keep); err != nil {
			internalError(w, r, "user_api: change password", err)
			return
		}
		_ = store.InsertAudit(db, config.Current.Database.Driver, currentUserEmail(r, db), "update", "user", "Changed password for user: "+account.email+" (id="+id+")", auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
		w.WriteHeader(http.StatusNoContent)
	}
}

// ChangeOwnPasswordHandler lets the user of a console session change their own password. An
// API token cannot do it. The current password is needed, and its failures are limited like
// the ones of the sign-in: a stolen session must not serve to guess it.
func ChangeOwnPasswordHandler(db *sql.DB) http.HandlerFunc {
	limiter := auth.NewLoginRateLimiter(auth.MaxLoginAttempts, auth.MaxLoginAttemptsPerIP, auth.LoginRateLimitWindow)
	return func(w http.ResponseWriter, r *http.Request) {
		session, reason := auth.ResolveSession(r, db, config.Current)
		if reason != "" {
			http.Error(w, "Sign in to the console to change your password", http.StatusForbidden)
			return
		}
		var req struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CurrentPassword == "" || req.NewPassword == "" {
			http.Error(w, "current_password and new_password are required", http.StatusBadRequest)
			return
		}
		account, ok := readPasswordAccount(w, r, db, session.UserID)
		if !ok {
			return
		}
		if !account.local() {
			http.Error(w, samlPasswordMessage, http.StatusConflict)
			return
		}
		ip, driver := auth.ClientIP(r, config.Current.WebUI.TrustedProxies), config.Current.Database.Driver
		attempt := limiter.Begin(ip, account.email)
		if attempt == nil {
			tooManyLogins(w)
			return
		}
		defer attempt.Release()
		if bcrypt.CompareHashAndPassword([]byte(account.hash), []byte(req.CurrentPassword)) != nil {
			attempt.Failed()
			_ = store.InsertAudit(db, driver, account.email, "password.refused", "user", "Own password not changed: the current password is wrong", ip)
			http.Error(w, "The current password is wrong", http.StatusBadRequest)
			return
		}
		attempt.Succeeded()
		if req.NewPassword == req.CurrentPassword {
			http.Error(w, "The new password must be different from the current one", http.StatusBadRequest)
			return
		}
		hash, ok := hashNewPassword(w, r, db, req.NewPassword, account)
		if !ok {
			return
		}
		err := store.ChangeOwnPassword(db, session.UserID, account.hash, hash, session.ID)
		if errors.Is(err, store.ErrAccountChanged) {
			http.Error(w, "Not changed: the account was changed at the same moment", http.StatusConflict)
			return
		}
		if err != nil {
			internalError(w, r, "password: change", err)
			return
		}
		_ = store.InsertAudit(db, driver, account.email, "update", "user", fmt.Sprintf("Changed own password (id=%d)", session.UserID), ip)
		w.WriteHeader(http.StatusNoContent)
	}
}

// AuthenticationSettingsHandler reads (GET) and changes (PUT) the password policy. A field
// left out of a PUT keeps its value, and an unknown one is refused.
func AuthenticationSettingsHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		before, err := store.ReadPasswordPolicy(db)
		if err != nil {
			internalError(w, r, "authentication settings: read", err)
			return
		}
		if r.Method == http.MethodGet {
			writeJSON(w, before)
			return
		}
		after := before
		body := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody))
		body.DisallowUnknownFields()
		if err := body.Decode(&after); err != nil {
			http.Error(w, "Bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := after.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := store.SavePasswordPolicy(db, after); err != nil {
			internalError(w, r, "authentication settings: save", err)
			return
		}
		auditPasswordPolicy(r, db, before, after)
		writeJSON(w, after)
	}
}

// auditPasswordPolicy writes one entry for each setting that changed.
func auditPasswordPolicy(r *http.Request, db *sql.DB, before, after store.PasswordPolicy) {
	for _, s := range []struct {
		name          string
		before, after any
	}{
		{"password_min_length", before.MinLength, after.MinLength},
		{"password_require_upper", before.RequireUpper, after.RequireUpper},
		{"password_require_lower", before.RequireLower, after.RequireLower},
		{"password_require_digit", before.RequireDigit, after.RequireDigit},
		{"password_require_special", before.RequireSpecial, after.RequireSpecial},
		{"password_refuse_personal", before.RefusePersonal, after.RefusePersonal},
	} {
		if s.before == s.after {
			continue
		}
		_ = store.InsertAuditBeforeAfter(db, config.Current.Database.Driver, currentUserEmail(r, db), "settings.update", "authentication_settings",
			fmt.Sprintf("%s set to %v", s.name, s.after), fmt.Sprint(s.before), fmt.Sprint(s.after), auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
	}
}
