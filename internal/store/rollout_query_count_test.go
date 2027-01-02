package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"sync"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	"modernc.org/sqlite"
)

// ---------------------------------------------------------------------------
// R10 performance regression: the pull path must stay O(1), not O(ring).
//
// The reviewer found that persistedGateFreshness called currentGroupVersion on
// every pull in an open ring. currentGroupVersion loads the ring's members and
// then issues per-member queries (agentConfigName + currentChecksumForConfig),
// so the per-pull cost became proportional to ring size again — exactly what the
// original read-path work removed. pullOrphanGate did the same for every gated
// ring on every orphan pull.
//
// The fix replaces that with a global configuration revision counter
// (dsc_settings.config_revision): the monitor stamps each persisted decision
// with the revision it saw, and the pull compares the stamped revision to the
// current one — a constant number of single-row reads regardless of ring size.
// This test asserts that a pull in a large ring issues a bounded (constant)
// number of SQL queries, not one per member.
// ---------------------------------------------------------------------------

// TestPullGateDecision_QueryCountBounded seeds a 2000-node ring and asserts that
// a single PullGateDecision issues a small constant number of SQL queries,
// independent of ring size. If the pull recomputed the ring's version per member
// it would issue ~2 queries per member (thousands) for a 2000-node ring; it must
// stay well under a small constant bound.
func TestPullGateDecision_QueryCountBounded(t *testing.T) {
	ctr := &queryCounter{}
	database := openCountingRolloutDB(t, ctr)
	if err := applyRolloutTestSchema(database); err != nil {
		t.Fatalf("schema: %v", err)
	}
	if _, err := database.Exec(`UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`); err != nil {
		t.Fatalf("master on: %v", err)
	}
	ck := seedConfig(t, database, "cfg", "mof-content")
	seedGroup(t, database, 1, "A")

	// Seed a 2000-node ring (each node applied + Success, bound to config "cfg"),
	// in one batch so the seeding time does not skew the test.
	tx, err := database.Begin()
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
	for i := 0; i < 2000; i++ {
		agentID := fmt.Sprintf("agent-%05d", i)
		if _, err := tx.Exec(`INSERT INTO agents (agent_id, node_name, state, needs_recompile, effective_group_id) VALUES (?, ?, 'Success', 0, 1)`, agentID, "NODE-"+agentID); err != nil {
			tx.Rollback()
			t.Fatalf("seed agent: %v", err)
		}
		if _, err := tx.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'cfg')`, agentID); err != nil {
			tx.Rollback()
			t.Fatalf("seed config link: %v", err)
		}
		if _, err := tx.Exec(`UPDATE agents SET applied_config_checksum = ? WHERE agent_id = ?`, ck, agentID); err != nil {
			tx.Rollback()
			t.Fatalf("seed applied: %v", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed tx: %v", err)
	}

	// One monitor pass persists a gate decision for the ring (the only recompute
	// engine). It is allowed to be O(ring).
	if _, err := RunRolloutMonitor(database, "sqlite"); err != nil {
		t.Fatalf("RunRolloutMonitor: %v", err)
	}

	// Warm up (settle connection setup / any lazy prepare), then measure a single
	// pull from a clean counter.
	if _, err := PullGateDecision(database, "agent-00000"); err != nil {
		t.Fatalf("warmup PullGateDecision: %v", err)
	}
	ctr.reset()
	dec, err := PullGateDecision(database, "agent-00000")
	if err != nil {
		t.Fatalf("PullGateDecision: %v", err)
	}
	n := ctr.total()
	t.Logf("pull for a 2000-node ring issued %d SQL queries (state=%s)", n, dec.State)
	// The pull is a constant number of single-row reads (settings + gate). A
	// per-member recompute would be ~2 * ringSize (>> 4000). Bound generously at
	// a small constant to catch any accidental O(ring) work without being flaky.
	if n > 30 {
		t.Fatalf("pull issued %d SQL queries; expected a constant (O(1)) bounded count for a 2000-node ring", n)
	}

	// The orphan path previously did the same per-member recompute for EVERY gated
	// ring on every orphan pull (R10). Seed an orphan node (no effective group)
	// and assert its pull is also a small constant, not O(rings * members).
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, needs_recompile) VALUES ('orphan', 'NODE-ORPHAN', 'Success', 0)`); err != nil {
		t.Fatalf("seed orphan: %v", err)
	}
	if _, err := PullGateDecision(database, "orphan"); err != nil {
		t.Fatalf("warmup orphan PullGateDecision: %v", err)
	}
	ctr.reset()
	od, err := PullGateDecision(database, "orphan")
	if err != nil {
		t.Fatalf("orphan PullGateDecision: %v", err)
	}
	on := ctr.total()
	t.Logf("orphan pull issued %d SQL queries (state=%s)", on, od.State)
	if on > 30 {
		t.Fatalf("orphan pull issued %d SQL queries; expected a constant (O(1)) bounded count for a 2000-node ring", on)
	}
}

// TestOverviewMOFReadsDoNotGrowWithNodes is the item-8 perf assertion: the ring
// overview (computeGroupProgress) must issue a CONSTANT number of configuration
// reads regardless of the node count, because the checksum is read from the
// stored mof_sha256 column once per distinct configuration (not once per node).
// Seeding 10 then 100 nodes and comparing the measured query count proves it.
func TestOverviewMOFReadsDoNotGrowWithNodes(t *testing.T) {
	ctr := &queryCounter{}
	database := openCountingRolloutDB(t, ctr)
	if err := applyRolloutTestSchema(database); err != nil {
		t.Fatalf("schema: %v", err)
	}
	if _, err := database.Exec(`UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`); err != nil {
		t.Fatalf("master on: %v", err)
	}
	ck := seedConfig(t, database, "cfg", "mof-content")
	seedGroup(t, database, 1, "A")

	seedRing := func(n int, prefix string) {
		tx, err := database.Begin()
		if err != nil {
			t.Fatalf("begin seed tx: %v", err)
		}
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("%s-%05d", prefix, i)
			if _, err := tx.Exec(`INSERT INTO agents (agent_id, node_name, state, needs_recompile, effective_group_id) VALUES (?, ?, 'Success', 0, 1)`, id, "NODE-"+id); err != nil {
				tx.Rollback()
				t.Fatalf("seed agent: %v", err)
			}
			if _, err := tx.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, 'cfg')`, id); err != nil {
				tx.Rollback()
				t.Fatalf("seed config link: %v", err)
			}
			if _, err := tx.Exec(`UPDATE agents SET applied_config_checksum = ? WHERE agent_id = ?`, ck, id); err != nil {
				tx.Rollback()
				t.Fatalf("seed applied: %v", err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit seed tx: %v", err)
		}
	}

	seedRing(10, "a")
	ctr.reset()
	if _, err := computeGroupProgress(database, 1); err != nil {
		t.Fatalf("progress 10: %v", err)
	}
	count10 := ctr.total()

	seedRing(90, "b")
	ctr.reset()
	if _, err := computeGroupProgress(database, 1); err != nil {
		t.Fatalf("progress 100: %v", err)
	}
	count100 := ctr.total()

	t.Logf("overview configuration reads: 10 nodes=%d, 100 nodes=%d", count10, count100)
	if count100 > count10 {
		t.Fatalf("configuration checksum reads grew with node count: %d -> %d", count10, count100)
	}
	// One membership query + one checksum lookup per distinct configuration (and
	// the window/gate lookup); it must be a tiny constant, far below N.
	if count10 > 8 {
		t.Fatalf("overview issued %d configuration reads for 10 nodes; expected a small constant", count10)
	}
}

// queryCounter counts SQL statements executed through a counting-connector DB.
type queryCounter struct {
	mu    sync.Mutex
	count int64
}

func (c *queryCounter) add(n int64) {
	c.mu.Lock()
	c.count += n
	c.mu.Unlock()
}

func (c *queryCounter) reset() {
	c.mu.Lock()
	c.count = 0
	c.mu.Unlock()
}

func (c *queryCounter) total() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

// countingConnector interposes on the physical connections database/sql opens,
// counting every SQL statement (R10 perf regression test). It is the wrapper
// pattern the modernc sqlite package documents for tracing/metrics.
type countingConnector struct {
	base driver.Connector
	ctr  *queryCounter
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
	ctr *queryCounter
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
	c.ctr.add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c *countingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.ctr.add(1)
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
	ctr *queryCounter
}

func (s *countingStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	s.ctr.add(1)
	if qc, ok := s.Stmt.(driver.StmtQueryContext); ok {
		return qc.QueryContext(ctx, args)
	}
	return s.Stmt.Query(namedValuesToValues(args))
}

func (s *countingStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	s.ctr.add(1)
	if ec, ok := s.Stmt.(driver.StmtExecContext); ok {
		return ec.ExecContext(ctx, args)
	}
	return s.Stmt.Exec(namedValuesToValues(args))
}

// namedValuesToValues converts database/sql's []driver.NamedValue to a
// []driver.Value, for the pre-NamedValue (context-free) driver.Stmt fallback.
func namedValuesToValues(args []driver.NamedValue) []driver.Value {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		out[i] = a.Value
	}
	return out
}

// openCountingRolloutDB opens an in-memory SQLite database whose statements are
// counted in ctr.
func openCountingRolloutDB(t *testing.T, ctr *queryCounter) *sql.DB {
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

// applyRolloutTestSchema builds the production schema via the migration runner
// (the single source of truth) so the group_gate/dsc_settings tables carry the
// config_revision column (R10) and all rollout tables/columns exist.
func applyRolloutTestSchema(database *sql.DB) error {
	return Migrate(database, "sqlite")
}

// TestCreateConfigurationModel_BumpsConfigRevision verifies the web-upload
// publish path (CreateConfigurationModel) bumps the global configuration revision
// (R10), so the pull path invalidates persisted gate decisions at O(1) cost. The
// sync path and UpdateConfigurationModel share the same tx helper.
func TestCreateConfigurationModel_BumpsConfigRevision(t *testing.T) {
	database := openCountingRolloutDB(t, &queryCounter{})
	if err := applyConfigPublishTestSchema(database); err != nil {
		t.Fatalf("schema: %v", err)
	}
	if rev := currentConfigRevision(database); rev != 0 {
		t.Fatalf("expected revision 0 before any publish, got %d", rev)
	}
	cm := &schema.ConfigurationModel{Name: "cfg", UploadedBy: "tester", MofFile: []byte("mof"), OriginalName: nil}
	if _, err := CreateConfigurationModel(database, cm); err != nil {
		t.Fatalf("CreateConfigurationModel: %v", err)
	}
	if rev := currentConfigRevision(database); rev != 1 {
		t.Fatalf("expected revision 1 after publish, got %d", rev)
	}
}

// applyConfigPublishTestSchema builds the production schema via the migration
// runner so the configuration_model and dsc_settings (config_revision) tables
// exist as on any real install.
func applyConfigPublishTestSchema(database *sql.DB) error {
	return Migrate(database, "sqlite")
}

// TestDeleteConfigurationModel_BumpsConfigRevision verifies that deleting a
// configuration invalidates persisted gate decisions (R10): it bumps the global
// revision, since any node bound to the deleted config now resolves to no
// checksum (a change the gate must see).
func TestDeleteConfigurationModel_BumpsConfigRevision(t *testing.T) {
	database := openCountingRolloutDB(t, &queryCounter{})
	if err := applyConfigPublishTestSchema(database); err != nil {
		t.Fatalf("schema: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('cfg', 'tester', ?)`, []byte("mof")); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	var id int64
	if err := database.QueryRow(`SELECT id FROM configuration_model WHERE name = 'cfg'`).Scan(&id); err != nil {
		t.Fatalf("get id: %v", err)
	}
	if rev := currentConfigRevision(database); rev != 0 {
		t.Fatalf("expected revision 0 before delete, got %d", rev)
	}
	if err := DeleteConfigurationModel(database, id); err != nil {
		t.Fatalf("DeleteConfigurationModel: %v", err)
	}
	if rev := currentConfigRevision(database); rev != 1 {
		t.Fatalf("expected revision 1 after delete, got %d", rev)
	}
}

// TestPruneOldConfigurationVersions_BumpsConfigRevision verifies that pruning a
// historical configuration version bumps the global revision (R10): a node bound
// to a versioned name that is pruned would otherwise keep its (now stale) gate
// decision until the next monitor tick. A prune that removes nothing does not
// bump.
func TestPruneOldConfigurationVersions_BumpsConfigRevision(t *testing.T) {
	database := openCountingRolloutDB(t, &queryCounter{})
	if err := applyConfigPublishTestSchema(database); err != nil {
		t.Fatalf("schema: %v", err)
	}
	// Active version (name == original_name) + one historical version.
	if _, err := database.Exec(`INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file) VALUES ('app', 'app', 'tester', ?)`, []byte("mof-base")); err != nil {
		t.Fatalf("seed base: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file) VALUES ('app-20260101_000000.000', 'app', 'tester', ?)`, []byte("mof-old")); err != nil {
		t.Fatalf("seed hist: %v", err)
	}
	if rev := currentConfigRevision(database); rev != 0 {
		t.Fatalf("expected revision 0 before prune, got %d", rev)
	}
	// maxKeep=1 => historyLimit=0 => the single historical version is pruned.
	deleted, err := PruneOldConfigurationVersions(database, 1)
	if err != nil {
		t.Fatalf("PruneOldConfigurationVersions: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 deleted version, got %d", deleted)
	}
	if rev := currentConfigRevision(database); rev != 1 {
		t.Fatalf("expected revision 1 after pruning, got %d", rev)
	}
}
