package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// maxActiveAPITokensPerUser bounds the number of active API tokens a single
// user can create. The self-service (web/profile.js) lets a user create tokens
// for themselves; without a cap, a user could multiply the tokens (and the
// state a caller must scan). Verification is now a single indexed SHA-256
// lookup, so the cap is a resource guard rather than an anti-DoS measure.
const maxActiveAPITokensPerUser = 10

// MaxAPITokenLabel is the length of the label column on SQL Server, in UTF-16 units. SQLite has
// no limit, and the label is copied in the audit and in the notifications.
const MaxAPITokenLabel = 255

// ErrAPITokenInvalid means that no active token has this value.
var ErrAPITokenInvalid = errors.New("invalid token")

// ErrTooManyAPITokens refuses another token for an account that has the maximum.
var ErrTooManyAPITokens = fmt.Errorf("too many active API tokens for this user (max %d): revoke one first", maxActiveAPITokensPerUser)

// Generates a random API token (48 bytes, base64).
func GenerateAPIToken() (string, error) {
	tokenBytes := make([]byte, 48)
	_, err := rand.Read(tokenBytes)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(tokenBytes), nil
}

// StoreAPIToken stores the hash of an API token for a user, with its end.
func StoreAPIToken(db *sql.DB, userId int64, plainToken, label string, expiresAt time.Time) error {
	// Active-token cap per user (see maxActiveAPITokensPerUser). COUNT(*) always
	// returns a row, so a scan error is a real failure: returning it keeps the cap
	// enforced (a failed read must not silently fall back to 0 active tokens).
	// An expired token does not count: nobody has to revoke it to create another one.
	// The count and the insertion follow a write on the row of the account, so that two
	// requests cannot both take the last place.
	driver := currentDriver()
	return inTx(db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(lockAccount, userId); err != nil {
			return err
		}
		var activeCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM user_api_tokens WHERE user_id = ? AND revoked_at IS NULL AND is_active = 1 AND expires_at > ?`, userId, NowValue(driver)).Scan(&activeCount); err != nil {
			return fmt.Errorf("count active API tokens for user %d: %w", userId, err)
		}
		if activeCount >= maxActiveAPITokensPerUser {
			return ErrTooManyAPITokens
		}
		// Store only the fast SHA-256 digest used for the O(1) indexed lookup in
		// CheckAPIToken. The legacy bcrypt token_hash column has been dropped: the
		// bcrypt verification path was retired and the hash was never read, so it is
		// no longer computed (removing a per-creation bcrypt cost) nor stored.
		// The creation timestamp is bound as a parameter (never concatenated);
		// NowValue keeps the driver's historical on-disk format.
		_, err := tx.Exec(`INSERT INTO user_api_tokens (user_id, token_sha256, label, is_active, created_at, expires_at) VALUES (?, ?, ?, 1, ?, ?)`,
			userId, sha256Hex(plainToken), label, NowValue(driver), timeValue(driver, expiresAt))
		return err
	})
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
// user_id if OK. It returns ErrAPITokenExpired for a token past its end, ErrAPITokenInvalid for
// an unknown or revoked one, and another error when the database gave no answer. It is the only
// check: the API, auth.IsAdmin and /metrics all go through it.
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
		return 0, ErrAPITokenInvalid
	}
	sha := sha256Hex(token)

	// Fast path: single indexed lookup. token_sha256 is unique, so at most one
	// row matches.
	var id, userId int64
	var expiresAt, lastUsed sql.NullString
	err := db.QueryRow(`SELECT id, user_id, expires_at, last_used_at FROM user_api_tokens WHERE token_sha256 = ? AND is_active = 1 AND revoked_at IS NULL`, sha).Scan(&id, &userId, &expiresAt, &lastUsed)
	if err == sql.ErrNoRows {
		return 0, ErrAPITokenInvalid
	}
	if err != nil {
		return 0, err
	}
	recordAPITokenUse(db, id, lastUsed.String)
	if apiTokenExpired(expiresAt.String, time.Now()) {
		return 0, ErrAPITokenExpired
	}
	return userId, nil
}

// DescribeAPIToken names the token that a request presents: its number, label and owner.
func DescribeAPIToken(db *sql.DB, token string) (string, error) {
	var id int64
	var label, owner string
	err := db.QueryRow(`SELECT t.id, COALESCE(t.label, ''), u.email FROM user_api_tokens t INNER JOIN users u ON u.id = t.user_id WHERE t.token_sha256 = ?`, sha256Hex(token)).Scan(&id, &label, &owner)
	return fmt.Sprintf("API token #%d %q of %s", id, label, owner), err
}

// LegacyAPIToken describes one token that was invalidated by the upgrade so the
// operator can tell which token and which owner are affected (see the
// api_token.legacy.invalidated security notification).
type LegacyAPIToken struct {
	ID     int64  // token id
	UserID int64  // owning user id
	Label  string // token label (may be empty)
	Owner  string // owning user email (may be empty if the user is gone)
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
// returns the number of tokens revoked and the details of each one (label and
// owning user email) so the caller can surface exactly which tokens are affected.
func RevokeLegacyAPITokens(db *sql.DB, driver string) (int, []LegacyAPIToken, error) {
	// Collect the affected tokens (with their owner email) before revoking so the
	// caller can identify them. InitDB runs before the server accepts traffic, so
	// there is no concurrent write that could change the set between this SELECT
	// and the UPDATE below.
	rows, err := db.Query(`SELECT t.id, t.user_id, COALESCE(t.label, ''), COALESCE(u.email, '')
		FROM user_api_tokens t LEFT JOIN users u ON u.id = t.user_id
		WHERE t.token_sha256 IS NULL AND t.is_active = 1 AND t.revoked_at IS NULL`)
	if err != nil {
		return 0, nil, err
	}
	var affected []LegacyAPIToken
	for rows.Next() {
		var lt LegacyAPIToken
		if err := rows.Scan(&lt.ID, &lt.UserID, &lt.Label, &lt.Owner); err != nil {
			rows.Close()
			return 0, nil, err
		}
		affected = append(affected, lt)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, nil, err
	}
	rows.Close()

	// Bind the revocation timestamp as a parameter (never concatenated);
	// NowValue keeps the driver's historical on-disk format.
	res, err := db.Exec(`UPDATE user_api_tokens SET is_active = 0, revoked_at = ?
		WHERE token_sha256 IS NULL AND is_active = 1 AND revoked_at IS NULL`, NowValue(driver))
	if err != nil {
		return 0, nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, nil, err
	}
	return int(n), affected, nil
}
