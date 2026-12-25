package testutil

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"sync"
	"testing"

	"modernc.org/sqlite"
)

// QueryCounter counts SQL statements executed through a counting-connector DB.
// It is used by query-count performance/regression tests (e.g. OPT2/F17: a poll
// must not re-read the same node row many times).
type QueryCounter struct {
	mu    sync.Mutex
	count int64
}

// Add records n more statements.
func (c *QueryCounter) Add(n int64) {
	c.mu.Lock()
	c.count += n
	c.mu.Unlock()
}

// Reset zeroes the counter.
func (c *QueryCounter) Reset() {
	c.mu.Lock()
	c.count = 0
	c.mu.Unlock()
}

// Total returns the number of statements executed since the last reset.
func (c *QueryCounter) Total() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

// countingConnector interposes on the physical connections database/sql opens,
// counting every SQL statement. It is the wrapper pattern the modernc sqlite
// package documents for tracing/metrics (and mirrors the one used by the rollout
// query-count test).
type countingConnector struct {
	base driver.Connector
	ctr  *QueryCounter
}

func (c countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, ctr: c.ctr}, nil
}

func (c countingConnector) Driver() driver.Driver {
	return c.base.Driver()
}

type countingConn struct {
	driver.Conn
	ctr *QueryCounter
}

// Unwrap lets the driver's Limit see through the wrapper, as documented.
func (c *countingConn) Unwrap() driver.Conn { return c.Conn }

func (c *countingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if pc, ok := c.Conn.(driver.ConnPrepareContext); ok {
		stmt, err := pc.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return &countingStmt{Stmt: stmt, ctr: c.ctr}, nil
	}
	stmt, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &countingStmt{Stmt: stmt, ctr: c.ctr}, nil
}

func (c *countingConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &countingStmt{Stmt: stmt, ctr: c.ctr}, nil
}

func (c *countingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.ctr.Add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c *countingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.ctr.Add(1)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if bt, ok := c.Conn.(driver.ConnBeginTx); ok {
		return bt.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

type countingStmt struct {
	driver.Stmt
	ctr *QueryCounter
}

func (s *countingStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	s.ctr.Add(1)
	if qc, ok := s.Stmt.(driver.StmtQueryContext); ok {
		return qc.QueryContext(ctx, args)
	}
	return s.Stmt.Query(namedValuesToValues(args))
}

func (s *countingStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	s.ctr.Add(1)
	if ec, ok := s.Stmt.(driver.StmtExecContext); ok {
		return ec.ExecContext(ctx, args)
	}
	return s.Stmt.Exec(namedValuesToValues(args))
}

func namedValuesToValues(args []driver.NamedValue) []driver.Value {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		out[i] = a.Value
	}
	return out
}

// OpenCountingDB opens an in-memory SQLite database whose statements are counted
// in ctr. The caller must create the tables it needs.
func OpenCountingDB(t *testing.T, ctr *QueryCounter) *sql.DB {
	t.Helper()
	base, err := sqlite.NewConnector(":memory:")
	if err != nil {
		t.Fatalf("sqlite connector: %v", err)
	}
	db := sql.OpenDB(countingConnector{base: base, ctr: ctr})
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}
