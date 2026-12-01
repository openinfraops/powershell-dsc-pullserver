package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"go-dsc-pull/internal/global"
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
	if driver == "mssql" || driver == "sqlserver" {
		// Use GETUTCDATE() for SQL Server (CURRENT_TIMESTAMP is server-local time).
		_, err = db.Exec(`INSERT INTO user_api_tokens (user_id, token_hash, label, is_active, created_at) VALUES (?, ?, ?, 1, `+NowExpr(driver)+`)`,
			userId, string(hash), label)
	} else {
		// Use formatted string for SQLite
		_, err = db.Exec(`INSERT INTO user_api_tokens (user_id, token_hash, label, is_active, created_at) VALUES (?, ?, ?, 1, ?)`,
			userId, string(hash), label, time.Now().Format("2006-01-02 15:04:05"))
	}
	return err
}

// Checks whether an API token is valid and active, returns the user_id if OK.
func CheckAPIToken(db *sql.DB, token string) (int64, error) {
       rows, err := db.Query(`SELECT user_id, token_hash, is_active FROM user_api_tokens WHERE revoked_at IS NULL`)
       if err != nil {
	       return 0, err
       }
       defer rows.Close()
       for rows.Next() {
	       var userId int64
	       var hash string
	       var isActive bool
	       if err := rows.Scan(&userId, &hash, &isActive); err != nil {
		       continue
	       }
	       if !isActive {
		       continue
	       }
	       if bcrypt.CompareHashAndPassword([]byte(hash), []byte(token)) == nil {
		       return userId, nil
	       }
       }
       return 0, errors.New("invalid token")
}
