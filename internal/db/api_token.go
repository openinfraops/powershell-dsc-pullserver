package db

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"golang.org/x/crypto/bcrypt"
	"time"
)

// maxActiveAPITokensPerUser bounds the number of active API tokens a single
// user can create. The self-service (web/profile.js) lets a user create tokens
// for themselves; without a cap, a user could multiply the tokens and slow down
// verification (which compares each active token with bcrypt) up to a denial of
// service.
const maxActiveAPITokensPerUser = 10

// Generates a random API token (48 bytes, base64).
func GenerateAPIToken() (string, error) {
	tokenBytes := make([]byte, 48)
	_, err := rand.Read(tokenBytes)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(tokenBytes), nil
}

// Stores the hash of the API token for a user.
func StoreAPIToken(db *sql.DB, userId int64, plainToken, label string) error {
	// Active-token cap per user (see maxActiveAPITokensPerUser).
	var activeCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM user_api_tokens WHERE user_id = ? AND revoked_at IS NULL AND is_active = 1`, userId).Scan(&activeCount)
	if activeCount >= maxActiveAPITokensPerUser {
		return fmt.Errorf("too many active API tokens for this user (max %d)", maxActiveAPITokensPerUser)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(plainToken), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	// Detect driver
	driver := "sqlite"
	if global.AppConfig != nil && global.AppConfig.Database.Driver != "" {
		driver = global.AppConfig.Database.Driver
	}
	// Store both the (hardened) bcrypt hash for backward compatibility with any
	// legacy reader and the fast SHA-256 digest used for the O(1) indexed lookup
	// in CheckAPIToken. The bcrypt generation is retained only so older code
	// paths/readers keep working; the verification path never needs it for
	// newly-created tokens.
	sha := sha256Hex(plainToken)
	if driver == "mssql" || driver == "sqlserver" {
		// Use GETUTCDATE() for SQL Server (CURRENT_TIMESTAMP is server-local time).
		_, err = db.Exec(`INSERT INTO user_api_tokens (user_id, token_hash, token_sha256, label, is_active, created_at) VALUES (?, ?, ?, ?, 1, `+NowExpr(driver)+`)`,
			userId, string(hash), sha, label)
	} else {
		// Use formatted string for SQLite
		_, err = db.Exec(`INSERT INTO user_api_tokens (user_id, token_hash, token_sha256, label, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)`,
			userId, string(hash), sha, label, time.Now().Format("2006-01-02 15:04:05"))
	}
	return err
}

// sha256Hex returns the lowercase hex-encoded SHA-256 digest of the given token.
// API tokens are high-entropy random secrets (48 bytes, base64), so a fast,
// deterministic hash is cryptographically sufficient and — unlike bcrypt — can
// be indexed to make active-token verification O(1) instead of O(N).
func sha256Hex(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CheckAPIToken verifies that an API token is valid and active, returning the
// user_id if OK.
//
// Security: a request carrying a token is validated here WITHOUT iterating over
// every active token with a bcrypt comparison. bcrypt is deliberately expensive,
// so an unauthenticated client sending random tokens could otherwise exhaust CPU
// in proportion to the number of active tokens (DoS). Instead we do a single,
// indexed O(1) lookup on the token's SHA-256 digest.
//
// Legacy tokens created before the token_sha256 column existed only carry a
// bcrypt hash. For those, we fall back to a scoped scan restricted to rows with
// no token_sha256 (so the scan size is bounded and shrinks as each legacy token
// is used once), and on a successful match we immediately backfill token_sha256
// so the next verification uses the fast path.
func CheckAPIToken(db *sql.DB, token string) (int64, error) {
	if token == "" {
		return 0, errors.New("invalid token")
	}
	sha := sha256Hex(token)

	// Fast path: single indexed lookup. token_sha256 is unique, so at most one
	// row matches.
	var userId int64
	err := db.QueryRow(`SELECT user_id FROM user_api_tokens WHERE token_sha256 = ? AND is_active = 1 AND revoked_at IS NULL`, sha).Scan(&userId)
	if err == nil {
		return userId, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}

	// Legacy fallback: only tokens that predate token_sha256 have a NULL
	// token_sha256. The scan is bounded by that set and each valid token is
	// migrated to the fast path below on first successful use. We read the
	// matched row first and close the cursor before writing, so the UPDATE does
	// not run against a still-open read snapshot (which can block on SQLite).
	rows, err := db.Query(`SELECT id, user_id, token_hash FROM user_api_tokens WHERE token_sha256 IS NULL AND is_active = 1 AND revoked_at IS NULL`)
	if err != nil {
		return 0, err
	}
	var matchedID, legacyUserID int64
	var matched bool
	for rows.Next() {
		var id int64
		var hash string
		if err := rows.Scan(&id, &legacyUserID, &hash); err != nil {
			continue
		}
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(token)) == nil {
			matchedID = id
			matched = true
			break
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if matched {
		// Migrate this legacy token to the fast path (best-effort).
		_, _ = db.Exec(`UPDATE user_api_tokens SET token_sha256 = ? WHERE id = ?`, sha, matchedID)
		return legacyUserID, nil
	}
	return 0, errors.New("invalid token")
}
