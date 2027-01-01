package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"golang.org/x/crypto/bcrypt"
)

const samlPasswordMessage = "This account signs in with SAML: its password belongs to the identity provider"

// passwordAccount is what is needed to set the password of an account.
type passwordAccount struct {
	id                                       int64 // 0 for an account to create
	firstName, lastName, email, source, hash string
}

func (a passwordAccount) local() bool { return !strings.EqualFold(a.source, "saml") }

// readPasswordAccount answers 404 for an unknown account, and returns false on any error.
func readPasswordAccount(w http.ResponseWriter, r *http.Request, db *sql.DB, id any) (passwordAccount, bool) {
	var a passwordAccount
	err := db.QueryRow(`SELECT id, COALESCE(first_name, ''), COALESCE(last_name, ''), email, COALESCE(source, ''), password_hash FROM users WHERE id = ?`, id).
		Scan(&a.id, &a.firstName, &a.lastName, &a.email, &a.source, &a.hash)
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

// newPassword is a password that the policy accepted.
type newPassword struct {
	hash   string
	policy store.PasswordPolicy
}

// acceptPassword checks a new password against the policy and returns its hash. It answers
// 400 with the rules that are not met, never with the password, and returns false.
func acceptPassword(w http.ResponseWriter, r *http.Request, db *sql.DB, password string, a passwordAccount) (newPassword, bool) {
	settings, err := store.ReadAuthenticationSettings(db)
	if err != nil {
		internalError(w, r, "password: read the policy", err)
		return newPassword{}, false
	}
	policy := settings.PasswordPolicy
	unmet := policy.Check(password, a.firstName, a.lastName, a.email)
	if len(unmet) == 0 {
		used, err := alreadyUsed(db, password, a, policy.History)
		if err != nil {
			internalError(w, r, "password: read the previous ones", err)
			return newPassword{}, false
		}
		if used {
			unmet = []string{policy.HistoryRule()}
		}
	}
	if len(unmet) > 0 {
		http.Error(w, "Password not accepted. It needs: "+strings.Join(unmet, "; "), http.StatusBadRequest)
		return newPassword{}, false
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		internalError(w, r, "password: hash", err)
		return newPassword{}, false
	}
	return newPassword{string(hash), policy}, true
}

// alreadyUsed tells whether the password is the current one of the account, or one of the
// previous ones that the policy looks at.
func alreadyUsed(db *sql.DB, password string, a passwordAccount, history int) (bool, error) {
	if history <= 0 || a.id == 0 {
		return false, nil
	}
	hashes, err := store.PreviousPasswordHashes(db, a.id, history)
	if err != nil {
		return false, err
	}
	for _, hash := range append(hashes, a.hash) {
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil {
			return true, nil
		}
	}
	return false, nil
}

// applyLoginLimits gives the limiter the limits that the administrators chose. When they
// cannot be read, it keeps the last ones.
func applyLoginLimits(db *sql.DB, limiter *auth.LoginRateLimiter) {
	settings, err := store.ReadAuthenticationSettings(db)
	if err != nil {
		slog.Error("read the limits on the failed sign-ins", "error", err)
		return
	}
	limiter.SetLimits(settings.MaxAttempts, settings.MaxAttemptsPerAddress, settings.Window())
}

// ChangeUserPasswordHandler lets an administrator set the password of another local account.
// Not of their own: a stolen session or API token must not be enough to take the account.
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
		caller := callerUserID(db, r)
		if caller == 0 {
			http.Error(w, "Not changed: the account that asks for it is not known", http.StatusForbidden)
			return
		}
		if caller == account.id {
			http.Error(w, "This is your own account: change its password on your profile page, or with POST /api/v1/my/password. The current password is needed.", http.StatusForbidden)
			return
		}
		accepted, ok := acceptPassword(w, r, db, req.NewPassword, account)
		if !ok {
			return
		}
		actor := currentUserEmail(r, db)
		err := store.ChangePassword(db, store.PasswordChange{
			UserID: account.id, NewHash: accepted.hash, History: accepted.policy.History,
			MustChange: accepted.policy.ChangeAtFirstSignIn, // the administrator knows this password
		})
		if err != nil {
			internalError(w, r, "user_api: change password", err)
			return
		}
		_ = store.InsertAudit(db, config.Current.Database.Driver, actor, "update", "user", "Changed password for user: "+account.email+" (id="+id+")", auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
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
		applyLoginLimits(db, limiter)
		attempt := limiter.Begin(ip, account.email)
		if attempt == nil {
			tooManyLogins(w, limiter)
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
		accepted, ok := acceptPassword(w, r, db, req.NewPassword, account)
		if !ok {
			return
		}
		err := store.ChangePassword(db, store.PasswordChange{
			UserID: session.UserID, NewHash: accepted.hash, OldHash: account.hash, KeepSession: session.ID, History: accepted.policy.History,
		})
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

// AuthenticationSettingsHandler reads (GET) and changes (PUT) the settings of the page
// "Authentication". A field left out of a PUT keeps its value, and an unknown one is refused.
func AuthenticationSettingsHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		before, err := store.ReadAuthenticationSettings(db)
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
		if err := store.SaveAuthenticationSettings(db, after); err != nil {
			internalError(w, r, "authentication settings: save", err)
			return
		}
		auditAuthenticationSettings(r, db, before, after)
		writeJSON(w, after)
	}
}

// auditAuthenticationSettings writes one entry for each setting that changed.
func auditAuthenticationSettings(r *http.Request, db *sql.DB, before, after store.AuthenticationSettings) {
	old, changed := before.Values(), after.Values()
	for _, name := range slices.Sorted(maps.Keys(changed)) {
		if old[name] == changed[name] {
			continue
		}
		_ = store.InsertAuditBeforeAfter(db, config.Current.Database.Driver, currentUserEmail(r, db), "settings.update", "authentication_settings",
			fmt.Sprintf("%s set to %s", name, changed[name]), old[name], changed[name], auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
	}
}
