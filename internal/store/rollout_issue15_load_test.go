//go:build load

package store

// Issue #15 ("Rollout cost grows with every node"): comparative load harness for
// one RunRolloutMonitor pass on SQLite and SQL Server.
//
//	$env:MSSQL_TEST_HOST='localhost'; $env:MSSQL_TEST_PORT='1434'
//	$env:MSSQL_TEST_USER='dsc_test'; $env:MSSQL_TEST_PASSWORD='...'
//	go test -tags load -run TestIssue15_RolloutMonitorCost ./internal/store -v -count=1
//
// Every SQL statement issued during the monitor pass is counted through a
// driver.Connector wrapper, so the per-node query growth is measured identically
// on both engines. Seeding is excluded from the count and the timer.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"modernc.org/sqlite"
)

var issue15SQL = struct {
	mu sync.Mutex
	m  map[string]int64
}{m: map[string]int64{}}

func issue15RecordSQL(q string) {
	fields := strings.Fields(strings.ToUpper(q))
	key := strings.Join(fields[:min(4, len(fields))], " ")
	issue15SQL.mu.Lock()
	issue15SQL.m[key]++
	issue15SQL.mu.Unlock()
}

func issue15TopSQL() string {
	issue15SQL.mu.Lock()
	defer issue15SQL.mu.Unlock()
	type kv struct {
		k string
		v int64
	}
	var all []kv
	for k, v := range issue15SQL.m {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v })
	var sb strings.Builder
	for i, item := range all {
		if i >= 15 {
			break
		}
		fmt.Fprintf(&sb, "\n  %5d x %s", item.v, item.k)
	}
	return sb.String()
}

// prepareCountingConnector only exposes Prepare/PrepareContext. The base driver
// keeps its own query processing (the "mssql" driver translates "?" placeholders
// in prepareContext), while every statement goes through countingStmt.
type prepareCountingConnector struct {
	base driver.Connector
	ctr  *queryCounter
}

func (c prepareCountingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &prepareCountingConn{Conn: conn, ctr: c.ctr}, nil
}

func (c prepareCountingConnector) Driver() driver.Driver { return c.base.Driver() }

type prepareCountingConn struct {
	driver.Conn
	ctr *queryCounter
}

func (c *prepareCountingConn) Unwrap() driver.Conn { return c.Conn }

func (c *prepareCountingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	issue15RecordSQL(query)
	var stmt driver.Stmt
	var err error
	if pc, ok := c.Conn.(driver.ConnPrepareContext); ok {
		stmt, err = pc.PrepareContext(ctx, query)
	} else {
		stmt, err = c.Conn.Prepare(query)
	}
	if err != nil {
		return nil, err
	}
	return &countingStmt{Stmt: stmt, ctr: c.ctr}, nil
}

func (c *prepareCountingConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &countingStmt{Stmt: stmt, ctr: c.ctr}, nil
}

func issue15SQLiteDB(t *testing.T, ctr *queryCounter) *sql.DB {
	t.Helper()
	base, err := sqlite.NewConnector(uniqueMemoryDBDSN(t))
	if err != nil {
		t.Fatalf("sqlite connector: %v", err)
	}
	db := sql.OpenDB(prepareCountingConnector{base: base, ctr: ctr})
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

// issue15MSSQLDB creates a throwaway SQL Server database and returns a connection
// whose statements are counted through the "mssql" driver (processQueryText=true).
func issue15MSSQLDB(t *testing.T, ctr *queryCounter) *sql.DB {
	t.Helper()
	host, port, user, pass := mssqlTestConfig(t)
	master, err := connectWithRetry(mssqlDSN(user, pass, host, port, "master"), 90*time.Second)
	if err != nil {
		t.Fatalf("connect to master: %v", err)
	}
	name := fmt.Sprintf("mssql_issue15_%d", time.Now().UnixNano())
	if _, err := master.Exec(fmt.Sprintf("CREATE DATABASE [%s]", name)); err != nil {
		master.Close()
		t.Fatalf("create database %s: %v", name, err)
	}
	t.Cleanup(func() {
		_, _ = master.Exec(fmt.Sprintf("ALTER DATABASE [%s] SET SINGLE_USER WITH ROLLBACK IMMEDIATE", name))
		_, _ = master.Exec(fmt.Sprintf("IF DB_ID(N'%s') IS NOT NULL DROP DATABASE [%s]", name, name))
		master.Close()
	})

	dsn := mssqlDSN(user, pass, host, port, name)
	raw, err := sql.Open("mssql", dsn)
	if err != nil {
		t.Fatalf("sql.Open(mssql): %v", err)
	}
	dc, ok := raw.Driver().(driver.DriverContext)
	if !ok {
		raw.Close()
		t.Fatal("mssql driver does not implement driver.DriverContext")
	}
	base, err := dc.OpenConnector(dsn)
	raw.Close()
	if err != nil {
		t.Fatalf("mssql OpenConnector: %v", err)
	}
	db := sql.OpenDB(prepareCountingConnector{base: base, ctr: ctr})
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if err := db.Ping(); err != nil {
		t.Fatalf("ping mssql test db: %v", err)
	}
	return db
}

func issue15Seed(t *testing.T, db *sql.DB, driverName string, nodes, rings int) {
	t.Helper()
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: driverName}}
	t.Cleanup(func() { config.Current = prev })

	if err := Migrate(db, driverName); err != nil {
		t.Fatalf("Migrate(%s): %v", driverName, err)
	}
	if _, err := db.Exec(`UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`); err != nil {
		t.Fatalf("master on: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES (?, 'test', ?)`, "cfg-common", []byte("mof-content")); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	ck := currentChecksumForConfig(db, "cfg-common")
	groupIDs := make([]int64, 0, rings)
	for i := 0; i < rings; i++ {
		id, err := CreateGroup(db, fmt.Sprintf("ring-%d", i+1), "load test", i+1)
		if err != nil {
			t.Fatalf("seed group: %v", err)
		}
		groupIDs = append(groupIDs, id)
		if _, err := CreateGroupRule(db, id, "tag", "", "ring", fmt.Sprintf("r%d", i+1), 0, true); err != nil {
			t.Fatalf("seed group rule: %v", err)
		}
	}
	for i := 0; i < nodes; i++ {
		agentID := fmt.Sprintf("agent-%05d", i)
		groupID := groupIDs[i%rings]
		if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state, needs_recompile, effective_group_id, applied_config_checksum) VALUES (?, ?, 'Success', 0, ?, ?)`,
			agentID, "NODE-"+agentID, groupID, ck); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
		if err := SetAgentTag(db, driverName, agentID, "ring", fmt.Sprintf("r%d", i%rings+1)); err != nil {
			t.Fatalf("seed tag: %v", err)
		}
		if _, err := db.Exec(`INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`, agentID, "cfg-common"); err != nil {
			t.Fatalf("seed config link: %v", err)
		}
	}
}

func TestIssue15_RolloutMonitorCost(t *testing.T) {
	const rings = 4
	sizes := []int{26, 100, 300}

	engines := []struct {
		name   string
		driver string
		open   func(*testing.T, *queryCounter) *sql.DB
	}{
		{"SQLite", "sqlite", issue15SQLiteDB},
		{"MSSQL", "mssql", issue15MSSQLDB},
	}

	for _, eng := range engines {
		t.Run(eng.name, func(t *testing.T) {
			perSize := map[int]int64{}
			t.Cleanup(func() {
				// Issue #15 "done when": one monitor pass must not cost more SQL
				// statements as the fleet grows (membership resolved once per tick).
				first, last := perSize[sizes[0]], perSize[sizes[len(sizes)-1]]
				if first == 0 || last == 0 {
					return
				}
				slope := float64(last-first) / float64(sizes[len(sizes)-1]-sizes[0])
				if slope > 0.5 {
					t.Errorf("%s: monitor cost still grows with the fleet: %+.2f query/node (%d -> %d queries for %d -> %d nodes)",
						eng.name, slope, first, last, sizes[0], sizes[len(sizes)-1])
				}
			})
			for _, n := range sizes {
				t.Run(fmt.Sprintf("%dnodes_%drings", n, rings), func(t *testing.T) {
					ctr := &queryCounter{}
					db := eng.open(t, ctr)
					issue15Seed(t, db, eng.driver, n, rings)
					ctr.reset()
					issue15SQL.mu.Lock()
					issue15SQL.m = map[string]int64{}
					issue15SQL.mu.Unlock()

					start := time.Now()
					msg, err := RunRolloutMonitor(db, eng.driver)
					elapsed := time.Since(start)
					if err != nil {
						t.Fatalf("RunRolloutMonitor: %v", err)
					}
					queries := ctr.total()
					perSize[n] = queries
					t.Logf("%s | nodes=%d rings=%d | queries=%d (%.1f/node) | elapsed=%s (%.3f ms/query) | %s%s",
						eng.name, n, rings, queries, float64(queries)/float64(n),
						elapsed, float64(elapsed.Microseconds())/1000/float64(max(queries, 1)), msg, issue15TopSQL())
				})
			}
		})
	}
}
