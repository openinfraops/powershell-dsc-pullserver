package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
	"golang.org/x/crypto/bcrypt"
)

// callerUserID resolves the numeric identifier of the current user from the
// authentication middleware context. The middleware stores there either the email
// (JWT, string) or the user id (API token, integer). Returns 0 if unresolved.
func callerUserID(db *sql.DB, r *http.Request) int64 {
	v := r.Context().Value("userId")
	switch id := v.(type) {
	case string:
		var uid int64
		found, err := store.QueryOptional(db.QueryRow("SELECT id FROM users WHERE email = ?", id), &uid)
		if err != nil {
			slog.Error("callerUserID: resolve user id by email", "error", err, "email", id)
			return 0
		}
		if !found {
			return 0 // email not found; absence is normal
		}
		return uid
	case int:
		return int64(id)
	case int64:
		return id
	case float64:
		return int64(id)
	}
	return 0
}

// isAdminOrSelf returns true if the current user is admin, or if its id
// matches targetID (target user id, as a string).
func isAdminOrSelf(db *sql.DB, r *http.Request, targetID string) bool {
	if auth.IsAdmin(r, db) {
		return true
	}
	uid := callerUserID(db, r)
	return uid > 0 && targetID != "" && strconv.FormatInt(uid, 10) == targetID
}

// isAdminOrSelfByToken returns true if the current user is admin, or if the
// token (by its id) belongs to the current user.
func isAdminOrSelfByToken(db *sql.DB, r *http.Request, tokenID string) bool {
	if auth.IsAdmin(r, db) {
		return true
	}
	var ownerID int64
	if err := db.QueryRow("SELECT user_id FROM user_api_tokens WHERE id = ?", tokenID).Scan(&ownerID); err != nil {
		return false
	}
	uid := callerUserID(db, r)
	return uid > 0 && ownerID == uid
}

// Returns the current user's info (from the JWT)
func MyUserInfoHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Retrieves the email from the context (JWT middleware)
		userId := r.Context().Value("userId")
		email, ok := userId.(string)
		if !ok || email == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		row := db.QueryRow("SELECT id, first_name, last_name, email, role, is_active, created_at, last_logon_date FROM users WHERE email = ?", email)
		var u schema.User
		var lastLogon sql.NullString
		var isActiveBool bool
		if err := row.Scan(&u.ID, &u.FirstName, &u.LastName, &u.Email, &u.Role, &isActiveBool, &u.CreatedAt, &lastLogon); err != nil {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		u.IsActive = isActiveBool
		if lastLogon.Valid {
			u.LastLogonDate = &lastLogon.String
		} else {
			u.LastLogonDate = nil
		}
		w.Header().Set("Content-Type", "application/json")
		// Surface the console-session expiry so the shared client wrapper
		// (jwt_session.js) can warn before it happens and offer renewal. These
		// fields are only meaningful for a browser session authenticated by the
		// cookie JWT; an API-token client has no console session, so they are
		// omitted.
		resp := myUserResponse{User: u}
		if config.Current != nil {
			if claims, reason := auth.ParseCookieJWT(r, config.Current); reason == "" {
				exp, _, maxExp := auth.SessionTimesOfClaims(claims, config.Current)
				e := exp.Unix()
				m := maxExp.Unix()
				resp.SessionExpiresAt = &e
				resp.SessionMaxExpiresAt = &m
				resp.SessionIdleMinutes = config.Current.WebUI.SessionIdleMinutesValue()
			}
		}
		json.NewEncoder(w).Encode(resp)
	}
}

// myUserResponse augments the user with the console-session expiry so the
// browser can warn/renew. The fields are pointer + omitempty so an API-token
// client (no cookie session) does not receive misleading zeros.
type myUserResponse struct {
	schema.User
	SessionExpiresAt    *int64 `json:"session_expires_at,omitempty"`
	SessionMaxExpiresAt *int64 `json:"session_max_expires_at,omitempty"`
	SessionIdleMinutes  int    `json:"session_idle_minutes,omitempty"`
}

// Lists a user's API tokens
func ListUserAPITokensHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userId := r.PathValue("id")
		if !isAdminOrSelf(db, r, userId) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		rows, err := db.Query("SELECT id, user_id, label, is_active, created_at, revoked_at, token_sha256 FROM user_api_tokens WHERE user_id = ?", userId)
		if err != nil {
			internalError(w, r, "user_api: list tokens", err)
			return
		}
		defer rows.Close()
		var tokens []schema.APIToken
		for rows.Next() {
			var t schema.APIToken
			var revokedAt sql.NullString
			var tokenSHA sql.NullString
			if err := rows.Scan(&t.ID, &t.UserID, &t.Label, &t.IsActive, &t.CreatedAt, &revokedAt, &tokenSHA); err != nil {
				internalError(w, r, "user_api: scan token", err)
				return
			}
			if revokedAt.Valid {
				t.RevokedAt = &revokedAt.String
			} else {
				t.RevokedAt = nil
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
			Label string `json:"label"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		token, err := store.GenerateAPIToken()
		if err != nil {
			http.Error(w, "Token generation error", http.StatusInternalServerError)
			return
		}
		// Store the hash
		id64, _ := strconv.ParseInt(userId, 10, 64)
		if err := store.StoreAPIToken(db, id64, token, req.Label); err != nil {
			internalError(w, r, "user_api: store token", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"token": token})
	}
}

// Revokes an API token (soft delete)
func RevokeUserAPITokenHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tokenId := r.PathValue("tokenid")
		if !isAdminOrSelfByToken(db, r, tokenId) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		// Bind the revocation timestamp as a parameter; NowValue keeps the
		// driver's historical on-disk format.
		_, err := db.Exec("UPDATE user_api_tokens SET is_active=0, revoked_at=? WHERE id=?", store.NowValue(config.Current.Database.Driver), tokenId)
		if err != nil {
			internalError(w, r, "user_api: revoke token", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// Deletes an API token (hard delete)
func DeleteUserAPITokenHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tokenId := r.PathValue("tokenid")
		if !isAdminOrSelfByToken(db, r, tokenId) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		_, err := db.Exec("DELETE FROM user_api_tokens WHERE id=?", tokenId)
		if err != nil {
			internalError(w, r, "user_api: delete token", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// tooManyLogins answers a login refused by the brute-force limiter.
func tooManyLogins(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "900")
	w.Header().Set("X-RateLimit-Limit", "5")
	http.Error(w, "Too many attempts. Please try again later.", http.StatusTooManyRequests)
}

// JWT login handler
func LoginHandler(db *sql.DB) http.HandlerFunc {
	// In-memory per-IP limiter for login brute-force protection.
	limiter := auth.NewLoginRateLimiter(auth.MaxLoginAttempts, auth.LoginRateLimitWindow)
	return func(w http.ResponseWriter, r *http.Request) {
		type LoginRequest struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		// Brute-force protection: blocks the IP if too many failures within the window.
		// Only honors X-Forwarded-For behind a configured proxy (trusted_proxies).
		ip := auth.ClientIP(r, config.Current.WebUI.TrustedProxies)
		driverName := config.Current.Database.Driver
		if !limiter.LoginAllowed(ip) {
			tooManyLogins(w)
			return
		}
		// No need for LoginResponse anymore, the token will be in the cookie
		var req LoginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		// Opened only once the body is read, so a slow client holds no attempt.
		attempt := limiter.Begin(ip, req.Username)
		if attempt == nil {
			tooManyLogins(w)
			return
		}
		defer attempt.Release()
		// We also fetch the source
		row := db.QueryRow("SELECT id, password_hash, source, role FROM users WHERE email = ? AND is_active = 1", req.Username)
		var id int64
		var hash string
		var source string
		var role string
		err := row.Scan(&id, &hash, &source, &role)
		if err == sql.ErrNoRows {
			attempt.Failed()
			_ = store.InsertAudit(db, driverName, req.Username, "login.failed", "users", "Failed login attempt for user: "+req.Username+" (no such user)", ip)
			http.Error(w, "Incorrect username or password", http.StatusUnauthorized)
			return
		} else if err != nil {
			slog.Error(fmt.Sprintf("[LOGIN] DB error: %v", err))
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		// If source = saml, we refuse password authentication. The response
		// is intentionally identical to the generic failure below so the
		// endpoint does not act as an account / identity-provider oracle; the
		// detailed reason is recorded only in the server-side audit log.
		if strings.ToLower(source) == "saml" {
			attempt.Failed()
			_ = store.InsertAudit(db, driverName, req.Username, "login.failed", "users", "Failed login attempt for user: "+req.Username+" (password auth not allowed for SAML user)", ip)
			http.Error(w, "Incorrect username or password", http.StatusUnauthorized)
			return
		}
		// Password verification
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
			attempt.Failed()
			_ = store.InsertAudit(db, driverName, req.Username, "login.failed", "users", "Failed login attempt for user: "+req.Username+" (invalid password)", ip)
			http.Error(w, "Incorrect username or password", http.StatusUnauthorized)
			return
		}
		attempt.Succeeded()
		// Updates the last login date
		if err := store.UpdateLastLogon(db, id); err != nil {
			slog.Error(fmt.Sprintf("[LOGIN] Error updating last_logon_date: %v", err))
		}
		appCfg := config.Current
		if appCfg == nil {
			slog.Error(fmt.Sprintf("[REGISTER][CONFIG] Error loading config: %v", err))
			http.Error(w, "Server configuration error: unable to load config", http.StatusInternalServerError)
			return
		}
		secretValue := auth.ResolveJWTSecret(appCfg)
		if secretValue == "" {
			http.Error(w, "Server configuration error: missing shared_secret", http.StatusInternalServerError)
			return
		}
		secret := []byte(secretValue)
		// The console session uses an idle lifetime (session_idle_minutes,
		// default 60) and keeps an absolute start (auth_time), so a role change
		// takes effect at the next renewal at the latest. The absolute window
		// (session_max_hours, default 12) bounds how long a session may live.
		now := time.Now()
		idleMin := appCfg.WebUI.SessionIdleMinutesValue()
		maxHours := appCfg.WebUI.SessionMaxHoursValue()
		authTime := now.Unix()
		expiresAt := auth.SessionExpiry(now, now, appCfg).Unix()
		claims := jwt.MapClaims{
			"sub":       req.Username,
			"exp":       expiresAt,
			"role":      role,
			"auth_time": authTime,
			"iat":       authTime,
		}
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		signed, err := token.SignedString(secret)
		if err != nil {
			http.Error(w, "Token error", http.StatusInternalServerError)
			return
		}
		maxExpiresAt := time.Unix(authTime, 0).Add(time.Duration(maxHours) * time.Hour).Unix()
		SetJWTCookie(w, signed, time.Unix(expiresAt, 0))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"expires_at":             expiresAt,
			"session_expires_at":     expiresAt,
			"session_max_expires_at": maxExpiresAt,
			"session_idle_minutes":   idleMin,
		})
	}
}

// List users
func ListUsersHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT id, first_name, last_name, email, role, is_active, created_at, last_logon_date, source FROM users")
		if err != nil {
			internalError(w, r, "user_api: list users", err)
			return
		}
		defer rows.Close()
		var users []schema.User
		for rows.Next() {
			var u schema.User
			var lastLogon sql.NullString
			var isActiveBool bool
			if err := rows.Scan(&u.ID, &u.FirstName, &u.LastName, &u.Email, &u.Role, &isActiveBool, &u.CreatedAt, &lastLogon, &u.Source); err != nil {
				continue
			}
			u.IsActive = isActiveBool
			if lastLogon.Valid {
				u.LastLogonDate = &lastLogon.String
			} else {
				u.LastLogonDate = nil
			}
			users = append(users, u)
		}
		json.NewEncoder(w).Encode(users)
	}
}

// Get user by id
func GetUserHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		row := db.QueryRow("SELECT id, first_name, last_name, email, role, is_active, created_at, last_logon_date, source FROM users WHERE id = ?", id)
		var u schema.User
		var lastLogon sql.NullString
		var isActiveBool bool
		if err := row.Scan(&u.ID, &u.FirstName, &u.LastName, &u.Email, &u.Role, &isActiveBool, &u.CreatedAt, &lastLogon, &u.Source); err != nil {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		u.IsActive = isActiveBool
		if lastLogon.Valid {
			u.LastLogonDate = &lastLogon.String
		} else {
			u.LastLogonDate = nil
		}
		json.NewEncoder(w).Encode(u)
	}
}

// Create user
func CreateUserHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			FirstName string `json:"first_name"`
			LastName  string `json:"last_name"`
			Email     string `json:"email"`
			Password  string `json:"password"`
			Role      string `json:"role"`
			IsActive  string `json:"is_active"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		if req.Password == "" {
			http.Error(w, "Password is required", http.StatusBadRequest)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			http.Error(w, "Error hashing password", http.StatusInternalServerError)
			return
		}
		isActive := req.IsActive == "1" || req.IsActive == "true"
		id, err := store.InsertReturningID(db, "INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)", req.FirstName, req.LastName, req.Email, string(hash), req.Role, isActive)
		if err != nil {
			internalError(w, r, "user_api: create user", err)
			return
		}
		// Audit: user creation is a documented audited event. Record the actor,
		// the created account and non-secret details — never the password/hash.
		actorEmail := currentUserEmail(r, db)
		driverName := config.Current.Database.Driver
		_ = store.InsertAudit(db, driverName, actorEmail, "create", "user", "Created user: "+req.Email+" (role: "+req.Role+")", r.RemoteAddr)
		u := schema.User{
			ID:        id,
			FirstName: req.FirstName,
			LastName:  req.LastName,
			Email:     req.Email,
			Role:      req.Role,
			IsActive:  isActive,
			Source:    "local",
		}
		json.NewEncoder(w).Encode(u)
	}
}

// Update user
func UpdateUserHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var u schema.User
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		_, err := db.Exec("UPDATE users SET first_name=?, last_name=?, email=?, role=?, is_active=?, last_logon_date=? WHERE id=?", u.FirstName, u.LastName, u.Email, u.Role, u.IsActive, u.LastLogonDate, id)
		if err != nil {
			internalError(w, r, "user_api: update user", err)
			return
		}
		// Audit: user update is a documented audited event. Record the actor,
		// the target account and non-secret details — never the password/hash.
		actorEmail := currentUserEmail(r, db)
		driverName := config.Current.Database.Driver
		_ = store.InsertAudit(db, driverName, actorEmail, "update", "user", "Updated user: "+id+" ("+u.Email+") (role: "+u.Role+")", r.RemoteAddr)
		json.NewEncoder(w).Encode(u)
	}
}

// Delete user
func DeleteUserHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		// actorEmail = userId/sub from context
		actorEmail := currentUserEmail(r, db)
		// Get email of the user being deleted
		deletedEmail := "?"
		row := db.QueryRow("SELECT email FROM users WHERE id = ?", id)
		var email string
		if err := row.Scan(&email); err == nil {
			deletedEmail = email
		}
		_, err := db.Exec("DELETE FROM users WHERE id=?", id)
		if err != nil {
			internalError(w, r, "user_api: delete user", err)
			return
		}
		// Audit suppression
		driverName := config.Current.Database.Driver
		_ = store.InsertAudit(db, driverName, actorEmail, "delete", "user", "Deleted user: "+id+" ("+deletedEmail+")", "")
		w.WriteHeader(http.StatusNoContent)
	}
}

// Activate/Deactivate user
func SetUserActiveHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		active := r.URL.Query().Get("active")
		isActive := 0
		if strings.ToLower(active) == "true" || active == "1" {
			isActive = 1
		}
		// actorEmail = userId/sub from context
		actorEmail := currentUserEmail(r, db)
		// Get email of the user being activated/deactivated
		targetEmail := "?"
		row := db.QueryRow("SELECT email FROM users WHERE id = ?", id)
		var email string
		if err := row.Scan(&email); err == nil {
			targetEmail = email
		}
		_, err := db.Exec("UPDATE users SET is_active=? WHERE id=?", isActive, id)
		if err != nil {
			internalError(w, r, "user_api: set user active", err)
			return
		}
		// Audit activation/deactivation
		driverName := config.Current.Database.Driver
		action := "deactivate"
		if isActive == 1 {
			action = "activate"
		}
		_ = store.InsertAudit(db, driverName, actorEmail, action, "user", action+" user: "+id+" ("+targetEmail+")", "")
		w.WriteHeader(http.StatusNoContent)
	}
}

// Change user password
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
		// Resolve the target user email for a readable audit message.
		targetEmail := "?"
		{
			row := db.QueryRow("SELECT email FROM users WHERE id = ?", id)
			var email string
			if err := row.Scan(&email); err == nil {
				targetEmail = email
			}
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			http.Error(w, "Hash error", http.StatusInternalServerError)
			return
		}
		// userId context contains JWT sub (email in this app).
		actorEmail := currentUserEmail(r, db)
		_, err = db.Exec("UPDATE users SET password_hash=? WHERE id=?", string(hash), id)
		if err != nil {
			internalError(w, r, "user_api: change password", err)
			return
		}
		// Audit password change
		driverName := config.Current.Database.Driver
		_ = store.InsertAudit(db, driverName, actorEmail, "update", "user", "Changed password for user: "+targetEmail+" (id="+id+")", "")
		w.WriteHeader(http.StatusNoContent)
	}
}

// Logout handler: deletes the JWT cookie server-side
func LogoutHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ClearJWTCookie(w)
		// Deleting the SAML session uses the LIVE runtime middleware so a logout
		// honours the current configuration (and does nothing when SAML is
		// disabled, since the live middleware is then nil).
		if smw := auth.CurrentSamlMiddleware(); smw != nil && smw.Session != nil {
			if err := smw.Session.DeleteSession(w, r); err != nil {
				slog.Error(fmt.Sprintf("[LOGOUT] Failed to delete SAML session: %v", err))
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
