package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// Lists a user's API tokens
func ListUserAPITokensHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userId := r.PathValue("id")
		if !isAdminOrSelf(db, r, userId) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		rows, err := db.Query("SELECT id, user_id, label, is_active, created_at, revoked_at, token_sha256, expires_at, last_used_at FROM user_api_tokens WHERE user_id = ?", userId)
		if err != nil {
			internalError(w, r, "user_api: list tokens", err)
			return
		}
		defer rows.Close()
		var tokens []schema.APIToken
		for rows.Next() {
			var t schema.APIToken
			var revokedAt sql.NullString
			var tokenSHA, expiresAt, lastUsed sql.NullString
			if err := rows.Scan(&t.ID, &t.UserID, &t.Label, &t.IsActive, &t.CreatedAt, &revokedAt, &tokenSHA, &expiresAt, &lastUsed); err != nil {
				internalError(w, r, "user_api: scan token", err)
				return
			}
			if revokedAt.Valid {
				t.RevokedAt = &revokedAt.String
			} else {
				t.RevokedAt = nil
			}
			if expiresAt.Valid {
				t.ExpiresAt = &expiresAt.String
			}
			if lastUsed.Valid {
				t.LastUsedAt = &lastUsed.String
			}
			// A NULL token_sha256 marks a legacy token invalidated by the upgrade.
			t.Legacy = !tokenSHA.Valid
			tokens = append(tokens, t)
		}
		w.Header().Set("Content-Type", "application/json")
		// Always return an array (possibly empty)
		if tokens == nil {
			w.Write([]byte("[]"))
		} else {
			json.NewEncoder(w).Encode(tokens)
		}
	}
}

// Creates a new API token for a user (returns the plaintext token)
func CreateUserAPITokenHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userId := r.PathValue("id")
		if !isAdminOrSelf(db, r, userId) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		var req struct {
			Label         string `json:"label"`
			ExpiresInDays *int   `json:"expires_in_days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		if len(utf16.Encode([]rune(req.Label))) > store.MaxAPITokenLabel {
			http.Error(w, fmt.Sprintf("label: at most %d characters", store.MaxAPITokenLabel), http.StatusBadRequest)
			return
		}
		settings, err := store.ReadAuthenticationSettings(db)
		if err != nil {
			internalError(w, r, "api token: read the maximum lifetime", err)
			return
		}
		// Without a choice, the token gets the maximum: a script of before 2.0.3 keeps working.
		days := settings.APITokenMaxDays
		if req.ExpiresInDays != nil {
			days = *req.ExpiresInDays
		}
		if days < 1 || days > settings.APITokenMaxDays {
			http.Error(w, fmt.Sprintf("expires_in_days must be between 1 and %d", settings.APITokenMaxDays), http.StatusBadRequest)
			return
		}
		token, err := store.GenerateAPIToken()
		if err != nil {
			http.Error(w, "Token generation error", http.StatusInternalServerError)
			return
		}
		// Store the hash
		id64, _ := strconv.ParseInt(userId, 10, 64)
		end := store.APITokenEnd(days)
		if err := store.StoreAPIToken(db, id64, token, req.Label, end); errors.Is(err, store.ErrTooManyAPITokens) {
			conflictError(w, r, "user_api: store token", err)
			return
		} else if err != nil {
			internalError(w, r, "user_api: store token", err)
			return
		}
		owner := userEmailByID(db, id64)
		details := fmt.Sprintf("Created the API token %q of %s, until %s", req.Label, owner, end.Format("2006-01-02"))
		if by := presentedAPIToken(r, db); by != "" {
			details += ", with the " + by
			notifyTokenCreatedByToken(r, db, by, owner)
		}
		auditAPIToken(r, db, "create", details)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"token": token, "expires_at": end.Format(time.RFC3339)})
	}
}

// auditAPIToken records an action on a token: its label and its owner, never the token.
func auditAPIToken(r *http.Request, db *sql.DB, action, details string) {
	_ = store.InsertAudit(db, config.Current.Database.Driver, currentUserEmail(r, db), action, "api_token", details, auth.ClientIP(r, config.Current.WebUI.TrustedProxies))
}

// presentedAPIToken names the API token that signs the request, "" for a console session.
func presentedAPIToken(r *http.Request, db *sql.DB) string {
	// The middleware gives the number of the user for an API token, and the e-mail for a session.
	if _, ok := r.Context().Value("userId").(int64); !ok {
		return ""
	}
	name, err := store.DescribeAPIToken(db, strings.TrimPrefix(r.Header.Get("Authorization"), "Token "))
	if err != nil {
		slog.Error("api token: name the one of the request", "error", err)
		return "API token of the request"
	}
	return name
}

// notifyTokenCreatedByToken tells the administrators that a token created another one: this is
// how a script renews its own, and also how a stolen one would last. The text does not change
// from one time to the next, so that a token gives one notification, with a count. Another
// token gives another one, even with the same label: a stolen token must not hide behind the
// one of a script.
func notifyTokenCreatedByToken(r *http.Request, db *sql.DB, by, owner string) {
	err := store.InsertOrBumpSecurityNotification(db, config.Current.Database.Driver, "api_token.created_by_token", owner, currentUserEmail(r, db), "medium",
		"The "+by+" created another token for "+owner+". If no script does this, revoke both.", time.Now().UTC())
	if err != nil {
		slog.Error("api token: notify", "error", err)
	}
}

func userEmailByID(db *sql.DB, id int64) string {
	var email string
	if err := db.QueryRow(`SELECT email FROM users WHERE id = ?`, id).Scan(&email); err != nil {
		return fmt.Sprintf("the user #%d", id)
	}
	return email
}

// describeAPIToken names a token for the audit, before it changes.
func describeAPIToken(db *sql.DB, tokenID string) string {
	var label sql.NullString
	var userID int64
	if err := db.QueryRow(`SELECT label, user_id FROM user_api_tokens WHERE id = ?`, tokenID).Scan(&label, &userID); err != nil {
		return "#" + tokenID
	}
	return fmt.Sprintf("%q of %s", label.String, userEmailByID(db, userID))
}

// endAPIToken runs the revocation or the deletion of a token, and audits it when it changed
// something.
func endAPIToken(w http.ResponseWriter, r *http.Request, db *sql.DB, action, done, query string, args ...any) {
	tokenID := r.PathValue("tokenid")
	if !isAdminOrSelfByToken(db, r, tokenID) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	name := describeAPIToken(db, tokenID)
	res, err := db.Exec(query, append(args, tokenID)...)
	if err != nil {
		internalError(w, r, "api token: "+action, err)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		auditAPIToken(r, db, action, done+" the API token "+name)
	}
	w.WriteHeader(http.StatusNoContent)
}

// Revokes an API token (soft delete)
func RevokeUserAPITokenHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		endAPIToken(w, r, db, "revoke", "Revoked", `UPDATE user_api_tokens SET is_active = 0, revoked_at = ? WHERE revoked_at IS NULL AND id = ?`, store.NowValue(config.Current.Database.Driver))
	}
}

// Deletes an API token (hard delete)
func DeleteUserAPITokenHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		endAPIToken(w, r, db, "delete", "Deleted", `DELETE FROM user_api_tokens WHERE id = ?`)
	}
}

// ListOpenAPITokensHandler lists the tokens of every active account that are not revoked, the
// first to end first. For the administrators.
func ListOpenAPITokensHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tokens, err := store.ListOpenAPITokens(db)
		if err != nil {
			internalError(w, r, "api token: list", err)
			return
		}
		writeJSON(w, tokens)
	}
}
