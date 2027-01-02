package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	"modernc.org/sqlite"
)

// queryHook runs before every statement. A returned error fails the statement, as a
// timeout or a deadlock would.
type queryHook struct {
	mu sync.Mutex
	fn func(query string) error
}

func (h *queryHook) set(fn func(string) error) {
	h.mu.Lock()
	h.fn = fn
	h.mu.Unlock()
}

// failOn makes the statements that contain fragment fail, count times (0: always).
func (h *queryHook) failOn(fragment string, count int) {
	var mu sync.Mutex
	n := 0
	h.set(func(q string) error {
		mu.Lock()
		defer mu.Unlock()
		if !strings.Contains(q, fragment) || (count > 0 && n >= count) {
			return nil
		}
		n++
		return errors.New("injected: i/o timeout")
	})
}

func (h *queryHook) call(q string) error {
	h.mu.Lock()
	fn := h.fn
	h.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn(q)
}

type hookConnector struct {
	driver.Connector
	hook *queryHook
}

func (c hookConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &hookConn{Conn: conn, hook: c.hook}, nil
}

type hookConn struct {
	driver.Conn
	hook *queryHook
}

func (c *hookConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.hook.call(q); err != nil {
		return nil, err
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c *hookConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.hook.call(q); err != nil {
		return nil, err
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c *hookConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

// ringLab is a database opened as the server does (file, foreign keys, WAL), with
// "rec" (1: r1, r2) and "prod" (2: p1, p2), which depends on it at 100 %. Every node
// is assigned by a tag rule and has applied the configuration "cfg", except those of a
// manual "prod", which run an older version: there is something to approve.
func ringLab(t *testing.T, prodMode string) (*sql.DB, *queryHook, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lab.db")
	setup, err := OpenDB(&config.DBConfig{Driver: "sqlite", Database: path})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := Migrate(setup, "sqlite"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	setup.Close()
	base, err := sqlite.NewConnector("file:" + filepath.ToSlash(path) + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		t.Fatalf("connector: %v", err)
	}
	hook := &queryHook{}
	db := sql.OpenDB(hookConnector{Connector: base, hook: hook})
	db.SetMaxOpenConns(8)
	t.Cleanup(func() { db.Close() })

	setRolloutMaster(t, db, true)
	ck := seedConfig(t, db, "cfg", "v1")
	for i, name := range []string{"rec", "prod"} {
		id := int64(i + 1)
		seedGroup(t, db, id, name)
		if _, err := CreateGroupRule(db, id, "tag", "", "env", name, 0, true); err != nil {
			t.Fatalf("rule: %v", err)
		}
		saveTestPolicy(t, db, id, EmptyDependencyDefault)
	}
	for _, n := range []struct{ id, env string }{{"r1", "rec"}, {"r2", "rec"}, {"p1", "prod"}, {"p2", "prod"}} {
		labNode(t, db, n.id, n.env, ck, "Success")
	}
	if err := AddGroupDependency(db, 2, 1); err != nil {
		t.Fatalf("dependency: %v", err)
	}
	mustExecStore(t, db, `UPDATE group_rollout_policy SET promotion_mode = ? WHERE group_id = 2`, prodMode)
	if prodMode == "manual" {
		mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id IN ('p1', 'p2')`)
	}
	return db, hook, ck
}

func labNode(t *testing.T, db *sql.DB, id, env, applied, state string) {
	t.Helper()
	rolloutSeedAgent(t, db, id, "NODE-"+id, "cfg", applied, state)
	mustExecStore(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES (?, 'env', ?)`, id, env)
}

func tick(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := RunRolloutMonitor(db, "sqlite"); err != nil {
		t.Fatalf("monitor: %v", err)
	}
}

func wantServed(t *testing.T, db *sql.DB, id string, served bool) {
	t.Helper()
	dec, err := PullGateDecision(db, id)
	if err != nil {
		t.Fatalf("pull %s: %v", id, err)
	}
	if dec.Blocked == served {
		t.Errorf("%s served=%v, want %v: %s (%s)", id, !dec.Blocked, served, dec.State, dec.Reason)
	}
}

func publish(t *testing.T, db *sql.DB, content string) {
	t.Helper()
	if _, err := ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "cfg", Data: []byte(content)}}); err != nil {
		t.Errorf("publish: %v", err)
	}
}

// A write to agents.state that brings no new version and no new report must not
// close the next ring, nor revoke its approval.
func TestValidationIgnoresStateRewrites(t *testing.T) {
	for name, rewrite := range map[string]func(*testing.T, *sql.DB){
		"identical MOF imported again": func(t *testing.T, db *sql.DB) {
			if _, err := ImportCompiledConfigurationsAndAssign(db, []service.CompiledConfiguration{{Name: "cfg", Data: []byte("v1")}}, map[string]string{"cfg": "r1"}); err != nil {
				t.Fatalf("import: %v", err)
			}
		},
		"poll after the import": func(t *testing.T, db *sql.DB) {
			mustExecStore(t, db, `UPDATE agents SET state = 'OK' WHERE agent_id = 'r1'`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			db, _, _ := ringLab(t, "manual")
			tick(t, db)
			if err := ApproveGroupGate(db, "sqlite", 2, "admin", "go"); err != nil {
				t.Fatalf("approve: %v", err)
			}
			rewrite(t, db)
			tick(t, db)
			wantServed(t, db, "p1", true)
		})
	}

	t.Run("revert before any node took the new version", func(t *testing.T) {
		db, _, _ := ringLab(t, "automatic")
		active := func() (id int64) {
			if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = 'cfg'`).Scan(&id); err != nil {
				t.Fatalf("active version: %v", err)
			}
			return id
		}
		v1 := active()
		publish(t, db, "v2")
		tick(t, db)
		wantServed(t, db, "p1", false)
		if err := RevertConfigurationModel(db, "sqlite", "cfg", active(), v1); err != nil {
			t.Fatalf("revert: %v", err)
		}
		tick(t, db)
		wantServed(t, db, "p1", true)
	})

	t.Run("a failed report still counts as not validated", func(t *testing.T) {
		db, _, _ := ringLab(t, "automatic")
		mustExecStore(t, db, `UPDATE agents SET state = 'OK', has_error_last_report = 1 WHERE agent_id = 'r1'`)
		tick(t, db)
		wantServed(t, db, "p1", false)
	})
}

// The upstream ring has just validated and the stored refusal predates it: a node
// that registers must get a new evaluation, not the old reason.
func TestOutdatedRefusalIsEvaluatedAgain(t *testing.T) {
	db, _, ck := ringLab(t, "automatic")
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'r1'`)
	tick(t, db)
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = ? WHERE agent_id = 'r1'`, ck)
	if _, err := BumpConfigRevision(db); err != nil {
		t.Fatalf("bump: %v", err)
	}
	if dec, err := PullGateDecisionRefreshed(db, "p1"); err != nil || dec.Blocked {
		t.Fatalf("got %+v (%v), want an open ring", dec, err)
	}
}

// A ring without a stored decision is evaluated on the first request.
func TestMissingDecisionIsEvaluated(t *testing.T) {
	db, _, _ := ringLab(t, "automatic")
	if err := RefreshMembershipCacheAll(db); err != nil {
		t.Fatalf("membership: %v", err)
	}
	if dec, err := PullGateDecisionRefreshed(db, "p1"); err != nil || dec.Blocked {
		t.Fatalf("got %+v (%v), want an open ring", dec, err)
	}
}

// An evaluation that cannot settle the decision must not hold the request.
func TestRefreshGivesUpWhenTheEvaluationFails(t *testing.T) {
	db, hook, _ := ringLab(t, "automatic")
	tick(t, db)
	if _, err := BumpConfigRevision(db); err != nil {
		t.Fatalf("bump: %v", err)
	}
	hook.failOn("SELECT id, name, COALESCE(description, '')", 0)
	start := time.Now()
	dec, err := PullGateDecisionRefreshed(db, "p1")
	if err != nil || !dec.Blocked {
		t.Fatalf("got %+v (%v), want a refusal", dec, err)
	}
	if d := time.Since(start); d > pullRefreshTimeout/2 {
		t.Fatalf("the request waited %s", d)
	}
}

// A configuration change during the evaluation outdates it: the request must wait
// for the next one.
func TestChangeDuringTheEvaluationIsWaitedFor(t *testing.T) {
	db, hook, _ := ringLab(t, "automatic")
	tick(t, db)
	if _, err := BumpConfigRevision(db); err != nil {
		t.Fatalf("bump: %v", err)
	}
	var once sync.Once
	hook.set(func(q string) error {
		if strings.HasPrefix(q, "UPDATE group_gate SET state") {
			once.Do(func() {
				hook.set(nil)
				if _, err := BumpConfigRevision(db); err != nil {
					t.Errorf("bump: %v", err)
				}
			})
		}
		return nil
	})
	if dec, err := PullGateDecisionRefreshed(db, "p1"); err != nil || dec.Blocked {
		t.Fatalf("got %+v (%v), want an open ring", dec, err)
	}
}

// Nodes that register together outdate each other's evaluation.
func TestSimultaneousRegistrationsAreServed(t *testing.T) {
	for round := 0; round < 5; round++ {
		db, _, _ := ringLab(t, "automatic")
		tick(t, db)
		var wg sync.WaitGroup
		for i := 0; i < 10; i++ {
			id := "new" + string(rune('0'+i))
			labNode(t, db, id, "rec", "", "pending_apply")
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := BumpConfigRevision(db); err != nil {
					t.Errorf("bump: %v", err)
				}
				RefreshRolloutForNewNode(db, "sqlite", id)
				if dec, err := PullGateDecisionRefreshed(db, id); err != nil || dec.Blocked {
					t.Errorf("%s: got %+v (%v), want served", id, dec, err)
				}
			}()
		}
		wg.Wait()
		<-RequestRolloutRefresh(db, "sqlite")
	}
}

// A failed pass must not end a force or an approval.
func TestAdminReleaseSurvivesAFailedPass(t *testing.T) {
	for _, fragment := range []string{
		"FROM group_rollout_policy",
		"FROM agent_group_assignments a LEFT JOIN",
		"SELECT tag_key, tag_value FROM agent_tags",
		"SELECT config_revision FROM dsc_settings",
	} {
		t.Run("force/"+fragment, func(t *testing.T) {
			db, hook, _ := ringLab(t, "automatic")
			mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'r1'`)
			tick(t, db)
			if err := ForceGroupGateOpen(db, "sqlite", 2, "admin", "urgent"); err != nil {
				t.Fatalf("force: %v", err)
			}
			hook.failOn(fragment, 0)
			_, _ = RunRolloutMonitor(db, "sqlite")
			hook.set(nil)
			tick(t, db)
			wantServed(t, db, "p1", true)
		})
		t.Run("approval/"+fragment, func(t *testing.T) {
			db, hook, _ := ringLab(t, "manual")
			tick(t, db)
			if err := ApproveGroupGate(db, "sqlite", 2, "admin", "go"); err != nil {
				t.Fatalf("approve: %v", err)
			}
			hook.failOn(fragment, 0)
			_, _ = RunRolloutMonitor(db, "sqlite")
			hook.set(nil)
			tick(t, db)
			wantServed(t, db, "p1", true)
		})
	}
}

// A force that expired stays expired, even when its version comes back and a pass
// fails in between.
func TestExpiredForceIsNotRevived(t *testing.T) {
	db, hook, _ := ringLab(t, "automatic")
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'r1'`)
	tick(t, db)
	if err := ForceGroupGateOpen(db, "sqlite", 2, "admin", "urgent"); err != nil {
		t.Fatalf("force: %v", err)
	}
	publish(t, db, "v2")
	tick(t, db)
	publish(t, db, "v1")
	hook.failOn("FROM group_rollout_policy", 0)
	_, _ = RunRolloutMonitor(db, "sqlite")
	hook.set(nil)
	tick(t, db)
	wantServed(t, db, "p1", false)
}

// Entering maintenance does not change the version of the ring.
func TestAdminReleaseSurvivesMaintenance(t *testing.T) {
	for _, mode := range []string{"manual", "automatic"} {
		t.Run(mode, func(t *testing.T) {
			db, _, _ := ringLab(t, mode)
			tick(t, db)
			var err error
			if mode == "manual" {
				err = ApproveGroupGate(db, "sqlite", 2, "admin", "go")
			} else {
				mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'r1'`)
				err = ForceGroupGateOpen(db, "sqlite", 2, "admin", "urgent")
			}
			if err != nil {
				t.Fatalf("release: %v", err)
			}
			for _, on := range []bool{true, false} {
				if err := SetAgentMaintenance(db, "sqlite", "p2", on, "x"); err != nil {
					t.Fatalf("maintenance: %v", err)
				}
				tick(t, db)
				wantServed(t, db, "p1", true)
			}
		})
	}
}

// A configuration published while an administrator releases a ring is not released.
func TestReleaseDoesNotCoverAConcurrentPublication(t *testing.T) {
	for _, mode := range []string{"force", "approve"} {
		t.Run(mode, func(t *testing.T) {
			policy := "automatic"
			if mode == "approve" {
				policy = "manual"
			}
			db, hook, _ := ringLab(t, policy)
			tick(t, db)
			var once sync.Once
			versionRead := false
			hook.set(func(q string) error {
				if strings.Contains(q, "FROM agent_group_assignments a LEFT JOIN") {
					versionRead = true
				}
				if versionRead && strings.Contains(q, "SELECT config_revision FROM dsc_settings") {
					once.Do(func() {
						hook.set(nil)
						publish(t, db, "v2")
					})
				}
				return nil
			})
			var err error
			if mode == "force" {
				err = ForceGroupGateOpen(db, "sqlite", 2, "admin", "for v1")
			} else {
				err = ApproveGroupGate(db, "sqlite", 2, "admin", "for v1")
			}
			if !errors.Is(err, ErrGatePublishedMeanwhile) {
				t.Errorf("error = %v, want ErrGatePublishedMeanwhile", err)
			}
			wantServed(t, db, "p1", false)
			tick(t, db)
			wantServed(t, db, "p1", false)
		})
	}
}

// A counter that cannot be read releases nothing, including while it is still 0
// (first publication after an upgrade).
func TestUnreadableRevisionFailsClosed(t *testing.T) {
	db, hook, _ := ringLab(t, "automatic")
	if rev := currentConfigRevision(db); rev != 0 {
		t.Fatalf("setup: revision = %d, want 0", rev)
	}
	tick(t, db)
	publish(t, db, "v2")
	hook.failOn("SELECT config_revision FROM dsc_settings", 0)
	wantServed(t, db, "p1", false)
	if _, err := RunRolloutMonitor(db, "sqlite"); err == nil {
		t.Error("the monitor must not store decisions without a revision")
	}
	wantServed(t, db, "p1", false)
}

// The row of a ring is never open before its first evaluation.
func TestFirstEvaluationNeverReleases(t *testing.T) {
	db, hook, _ := ringLab(t, "automatic")
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = NULL`)
	mustExecStore(t, db, `UPDATE group_rollout_policy SET observation_minutes = 5 WHERE group_id = 2`)
	if err := RefreshMembershipCacheAll(db); err != nil {
		t.Fatalf("membership: %v", err)
	}
	var busy sync.Mutex
	hook.set(func(string) error {
		if !busy.TryLock() {
			return nil
		}
		defer busy.Unlock()
		if dec, _ := PullGateDecision(db, "p1"); !dec.Blocked {
			t.Error("prod was open during its first evaluation")
		}
		return nil
	})
	tick(t, db)
	hook.set(nil)
	wantServed(t, db, "p1", false)
}

// One failed read of the tags must not take a late node out of the upstream ring.
func TestTagReadErrorKeepsTheNodeInItsRing(t *testing.T) {
	db, hook, _ := ringLab(t, "automatic")
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'r1'`)
	tick(t, db)
	for n := 1; n <= 8; n++ {
		seen := 0
		hook.set(func(q string) error {
			if strings.Contains(q, "SELECT tag_key, tag_value FROM agent_tags") {
				if seen++; seen == n {
					return errors.New("injected: i/o timeout")
				}
			}
			return nil
		})
		tick(t, db)
		hook.set(nil)
		wantServed(t, db, "p1", false)
	}
}

// A forced ring whose evaluation keeps failing raises one alert per episode.
func TestFailingForcedRingAlertsOnce(t *testing.T) {
	db, hook, _ := ringLab(t, "automatic")
	tick(t, db)
	if err := ForceGroupGateOpen(db, "sqlite", 2, "admin", "urgent"); err != nil {
		t.Fatalf("force: %v", err)
	}
	for episode := 1; episode <= 2; episode++ {
		hook.failOn("FROM group_rollout_policy", 0)
		for i := 0; i < 5; i++ {
			_, _ = RunRolloutMonitor(db, "sqlite")
		}
		hook.set(nil)
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'rollout.gate.blocked' AND details LIKE '%"prod"%'`).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		if n != episode {
			t.Errorf("episode %d: %d alerts, want %d", episode, n, episode)
		}
		tick(t, db)
		wantServed(t, db, "p1", true)
	}
}

// A cycle must neither be accepted when the dependencies cannot be read, nor stop the
// server when the database holds one.
func TestDependencyCycle(t *testing.T) {
	t.Run("read error", func(t *testing.T) {
		db, hook, _ := ringLab(t, "automatic")
		hook.failOn("SELECT depends_on_group_id FROM group_dependencies", 0)
		if err := AddGroupDependency(db, 1, 2); err == nil {
			t.Error("the dependency was accepted without a check")
		}
	})
	t.Run("opposite edges together", func(t *testing.T) {
		db, _, _ := ringLab(t, "automatic")
		for round := 0; round < 20; round++ {
			mustExecStore(t, db, `DELETE FROM group_dependencies`)
			var wg sync.WaitGroup
			for _, edge := range [][2]int64{{1, 2}, {2, 1}} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_ = AddGroupDependency(db, edge[0], edge[1])
				}()
			}
			wg.Wait()
			var n int
			if err := db.QueryRow(`SELECT COUNT(*) FROM group_dependencies`).Scan(&n); err != nil || n != 1 {
				t.Fatalf("round %d: %d edges (%v), want 1", round, n, err)
			}
		}
	})
	t.Run("already stored", func(t *testing.T) {
		db, _, _ := ringLab(t, "automatic")
		mustExecStore(t, db, `INSERT INTO group_dependencies (group_id, depends_on_group_id) VALUES (1, 2)`)
		tick(t, db)
		wantServed(t, db, "p1", false)
		if g, _ := GetGroupGate(db, 2); !strings.Contains(g.BlockingReason, "dependency cycle") {
			t.Errorf("reason = %q, want the cycle", g.BlockingReason)
		}
		if err := RemoveGroupDependency(db, 1, 2); err != nil {
			t.Fatalf("remove: %v", err)
		}
		tick(t, db)
		wantServed(t, db, "p1", true)
	})
}

// A ring released then frozen again during an evaluation is in the state that was
// read, but the decision was computed without the freeze (issue #9).
func TestEvaluationMadeWithoutTheFreezeIsRefused(t *testing.T) {
	db, _, _ := ringLab(t, "automatic")
	tick(t, db)
	if err := FreezeGroupGate(db, "sqlite", 1, "admin", "stop"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	seen, err := GetGroupGate(db, 1)
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	if saved, err := saveGateEvaluation(db, "sqlite", seen, GateDecision{State: GateStateOpen}, "v", 0); err != nil || saved {
		t.Fatalf("saved=%v err=%v, want the evaluation refused", saved, err)
	}
	wantServed(t, db, "r1", false)
}

// The history shows each opening, closing and automatic freeze once, in order.
func TestGateHistoryRecordsTransitions(t *testing.T) {
	db, _, ck := ringLab(t, "automatic")
	step := func(query string, args ...interface{}) {
		if query != "" {
			mustExecStore(t, db, query, args...)
		}
		tick(t, db)
		tick(t, db)
	}
	step("")
	step(`UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'r1'`)
	step(`UPDATE agents SET applied_config_checksum = ? WHERE agent_id = 'r1'`, ck)
	step(`UPDATE agents SET state = 'Failure', has_error_last_report = 1 WHERE agent_id = 'p1'`)
	step(`UPDATE agents SET state = 'Success', has_error_last_report = 0 WHERE agent_id = 'p1'`)
	if err := FreezeGroupGate(db, "sqlite", 2, "admin", "stop"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	step("")
	if err := UnfreezeGroupGate(db, "sqlite", 2, "admin", "go"); err != nil {
		t.Fatalf("unfreeze: %v", err)
	}
	mustExecStore(t, db, `UPDATE agents SET applied_config_checksum = 'OLD' WHERE agent_id = 'p1'`)
	step(`UPDATE group_rollout_policy SET promotion_mode = 'manual' WHERE group_id = 2`)

	events, err := ListGroupGateEvents(db, 2, 0)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	var got []string
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		got = append(got, e.Action)
		if (e.Action == GateEventClosed || e.Action == GateEventAutoFrozen) && (e.Reason == "" || e.Actor != "system") {
			t.Errorf("incomplete entry: %+v", e)
		}
	}
	want := "open closed open auto_frozen open freeze unfreeze open closed"
	if strings.Join(got, " ") != want {
		t.Errorf("history = %v, want %s", got, want)
	}
}
