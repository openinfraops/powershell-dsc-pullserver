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
// for themselves; without a cap, a user could multiply the tokens (and the
// state a caller must scan). Verification is now a single indexed SHA-256
// lookup, so the cap is a resource guard rather than an anti-DoS measure.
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
	// Store the fast SHA-256 digest used for the O(1) indexed lookup in
	// CheckAPIToken. The token_hash column (bcrypt) is retained for historical
	// rows only; the legacy bcrypt verification path has been retired, so it is
	// still populated here solely because the column is NOT NULL in the schema.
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
// in proportion to the number of active tokens (DoS). We do a single, indexed
// O(1) lookup on the token's SHA-256 digest.
//
// The legacy bcrypt fallback (tokens created before token_sha256 existed) was
// retired as part of the API-token migration. A token without a token_sha256
// digest never matches the indexed lookup, so it is rejected here; leftover
// such tokens are revoked by RevokeLegacyAPITokens during InitDB.
func CheckAPIToken(db *sql.DB, token string) (int64, error) {
	if token == "" {
		return 0, errors.New("invalid token")
	}
	sha := sha256Hex(token)

	// Fast path: single indexed lookup. token_sha256 is unique, so at most one
	// row matches.
	var userId int64
	err := db.QueryRow(`SELECT user_id FROM user_api_tokens WHERE token_sha256 = ? AND is_active = 1 AND revoked_at IS NULL`, sha).Scan(&userId)
	if err == sql.ErrNoRows {
		return 0, errors.New("invalid token")
	}
	if err != nil {
		return 0, err
	}
	return userId, nil
}

// RevokeLegacyAPITokens completes the API-token migration by deactivating every
// token that still lacks a token_sha256 digest. Such tokens were created before
// the indexed SHA-256 lookup existed and carry only a bcrypt hash; since the
// legacy bcrypt verification path is retired (see CheckAPIToken) they can no
// longer be validated. Deactivating them makes the cutover visible (they show as
// revoked in the Web UI) and forces the user to create a new token.
//
// The statement is idempotent: it only touches rows that are still active and
// not already revoked, so re-running it on every startup revokes nothing. It
// returns the number of tokens revoked.
func RevokeLegacyAPITokens(db *sql.DB, driver string) (int, error) {
	res, err := db.Exec(`UPDATE user_api_tokens SET is_active = 0, revoked_at = ` + NowExpr(driver) +
		` WHERE token_sha256 IS NULL AND is_active = 1 AND revoked_at IS NULL`)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}
