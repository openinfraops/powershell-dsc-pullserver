package store

import (
	"fmt"
	"sync/atomic"
	"testing"
)

// memdbSeq guarantees a unique :memory: database name per call, so the shared
// cache (cache=shared) isolates each test.
var memdbSeq uint64

// uniqueMemoryDBDSN returns a SQLite DSN to a SHARED in-memory database
// (cache=shared). Without a shared cache, each connection in the pool gets its
// own empty database, which breaks schema visibility ("no such table" errors);
// and forcing SetMaxOpenConns(1) to work around that blocks queries that need
// several simultaneous connections. The shared cache lets the pool grow while
// still seeing the same database.
func uniqueMemoryDBDSN(t *testing.T) string {
	t.Helper()
	n := atomic.AddUint64(&memdbSeq, 1)
	return fmt.Sprintf("file:memdb_%d?mode=memory&cache=shared", n)
}
