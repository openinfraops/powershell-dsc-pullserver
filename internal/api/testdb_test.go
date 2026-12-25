package api

import (
	"fmt"
	"sync/atomic"
	"testing"
)

// memdbSeq guarantees a unique :memory: DB name per call, so the shared cache
// (cache=shared) isolates each test.
var memdbSeq uint64

// testutil.UniqueMemoryDSN returns a SQLite DSN to a SHARED in-memory DB (cache=shared).
// Without shared cache, each pool connection gets its own empty DB, which breaks
// schema visibility ("no such table" errors); and forcing SetMaxOpenConns(1) to
// work around that blocks handlers that need multiple simultaneous connections
// (e.g. GetAgentsHandler). Shared cache allows the pool to grow while still seeing
// the same DB.
func uniqueMemoryDSN(t *testing.T) string {
	t.Helper()
	n := atomic.AddUint64(&memdbSeq, 1)
	return fmt.Sprintf("file:memdb_%d?mode=memory&cache=shared", n)
}
