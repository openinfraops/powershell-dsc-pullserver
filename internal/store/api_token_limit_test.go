package store

import (
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestAPITokenLimit(t *testing.T) {
	for range 10 {
		checkTokenLimit(t, fileTestDBWithUser)
	}
}

func TestMSSQL_APITokenLimit(t *testing.T) { checkTokenLimit(t, mssqlTestDBWithUser) }

// Simultaneous requests get at most 10 tokens together, and the others are refused for this
// reason only.
func checkTokenLimit(t *testing.T, setup func(*testing.T) (*sql.DB, int64)) {
	t.Helper()
	db, user := setup(t)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			err := StoreAPIToken(db, user, fmt.Sprintf("token-%d", i), "x", APITokenEnd(10))
			if err != nil && !strings.Contains(err.Error(), "too many active API tokens") {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := countTableRows(t, db, "user_api_tokens"); n != maxActiveAPITokensPerUser {
		t.Fatalf("%d tokens, want %d", n, maxActiveAPITokensPerUser)
	}
}
