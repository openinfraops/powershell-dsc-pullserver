package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

// TestListUserAPITokens_MarksLegacy verifies that the token list flags a legacy
// token (one with no token_sha256 digest, i.e. predating the SHA-256 lookup and
// invalidated by the upgrade) so the web console can prompt its renewal — and
// that the token_sha256 digest itself is never exposed to the client.
func TestListUserAPITokens_MarksLegacy(t *testing.T) {
	database, err := sql.Open("sqlite", testutil.UniqueMemoryDSN(t))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	database.SetMaxOpenConns(1)

	if _, err := database.Exec(`CREATE TABLE user_api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token_sha256 TEXT NULL,
		label TEXT,
		is_active INTEGER DEFAULT 1,
		created_at TIMESTAMP,
		revoked_at TIMESTAMP NULL,
		expires_at TIMESTAMP NULL,
		last_used_at TIMESTAMP NULL)`); err != nil {
		t.Fatalf("create user_api_tokens: %v", err)
	}
	// A modern token (has a SHA-256 digest) and a legacy token (no digest).
	if _, err := database.Exec(`INSERT INTO user_api_tokens (user_id, token_sha256, label, is_active, created_at) VALUES (7, 'modernsha', 'modern', 1, '2026-01-01 00:00:00')`); err != nil {
		t.Fatalf("insert modern token: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO user_api_tokens (user_id, token_sha256, label, is_active, created_at, revoked_at) VALUES (7, NULL, 'legacy', 0, '2025-01-01 00:00:00', '2026-06-01 00:00:00')`); err != nil {
		t.Fatalf("insert legacy token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/7/tokens", nil)
	req.SetPathValue("id", "7")
	// Authenticate as user 7 (self) via the middleware context; no JWT needed.
	req = req.WithContext(context.WithValue(req.Context(), "userId", int64(7)))
	rec := httptest.NewRecorder()

	ListUserAPITokensHandler(database)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	var tokens []schema.APIToken
	if err := json.Unmarshal(rec.Body.Bytes(), &tokens); err != nil {
		t.Fatalf("decode tokens: %v", err)
	}
	if len(tokens) != 2 {
		t.Fatalf("got %d tokens, want 2", len(tokens))
	}

	var modern, legacy bool
	for _, tok := range tokens {
		if tok.Label == "modern" {
			modern = !tok.Legacy
		}
		if tok.Label == "legacy" {
			legacy = tok.Legacy
		}
	}
	if !modern {
		t.Fatalf("modern token should not be flagged as legacy")
	}
	if !legacy {
		t.Fatalf("legacy token should be flagged for renewal")
	}

	// The token_sha256 digest must never be exposed to the client.
	if strings.Contains(rec.Body.String(), "modernsha") {
		t.Fatalf("token_sha256 digest leaked in the token list response")
	}
}
