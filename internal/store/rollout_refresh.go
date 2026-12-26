package store

import (
	"database/sql"
	"sync"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
)

// ---------------------------------------------------------------------------
// Evaluation on demand
// ---------------------------------------------------------------------------
//
// The rollout monitor evaluates the gates on an interval. Between two ticks, a
// change of the configuration set (a registration, the compilation of a MOF, a
// publication) makes every stored release decision outdated, and the pull path
// refuses it. The gates are therefore also evaluated on demand.

// pullRefreshTimeout bounds how long a pull waits for that evaluation. After it,
// the node gets the refusal and comes back on its next cycle.
const pullRefreshTimeout = 5 * time.Second

// rolloutPassMu serializes the monitor passes of this process.
var rolloutPassMu sync.Mutex

type rolloutRefresh struct {
	database *sql.DB
	driver   string
	done     chan struct{}
}

var (
	refreshMu      sync.Mutex
	refreshNext    *rolloutRefresh // requested, not started yet
	refreshRunning bool
)

// RequestRolloutRefresh asks for an evaluation of the gates and returns a channel
// closed when it is over. The evaluation starts after the call, so it sees every
// change committed before it. Requests made while a pass runs share the next one:
// many nodes registering or pulling together do not start as many passes.
func RequestRolloutRefresh(database *sql.DB, driver string) <-chan struct{} {
	refreshMu.Lock()
	defer refreshMu.Unlock()
	if refreshNext == nil || refreshNext.database != database {
		if refreshNext != nil {
			// Another database (tests only): do not leave its callers waiting.
			close(refreshNext.done)
		}
		refreshNext = &rolloutRefresh{database: database, driver: driver, done: make(chan struct{})}
	}
	done := refreshNext.done
	if !refreshRunning {
		refreshRunning = true
		go runRolloutRefreshes()
	}
	return done
}

func runRolloutRefreshes() {
	for {
		refreshMu.Lock()
		req := refreshNext
		refreshNext = nil
		if req == nil {
			refreshRunning = false
			refreshMu.Unlock()
			return
		}
		refreshMu.Unlock()
		if _, err := RunRolloutMonitor(req.database, req.driver); err != nil {
			logs.Errorf("[ROLLOUT] evaluation on demand: %v", err)
		}
		close(req.done)
	}
}

// RefreshRolloutForNewNode places a node that has just registered in its ring and
// evaluates the gates, without waiting for the monitor. It does nothing while
// deployment by group is off.
func RefreshRolloutForNewNode(database *sql.DB, driver, agentID string) {
	if !RolloutEnabled(database) {
		return
	}
	if err := RefreshAgentMembershipCache(database, agentID); err != nil {
		logs.Errorf("[ROLLOUT] ring of new node %s: %v", agentID, err)
	}
	RequestRolloutRefresh(database, driver)
}

// PullGateDecisionRefreshed is PullGateDecision for the node requests. When the
// stored decision is only outdated by a configuration change, it waits for a new
// evaluation: answering at once would hold the node back for a whole LCM cycle
// although its ring may be open.
func PullGateDecisionRefreshed(database *sql.DB, agentID string) (GateDecision, error) {
	dec, err := PullGateDecision(database, agentID)
	if err != nil || !dec.Outdated {
		return dec, err
	}
	timeout := time.NewTimer(pullRefreshTimeout)
	defer timeout.Stop()
	select {
	case <-RequestRolloutRefresh(database, currentDriver()):
		return PullGateDecision(database, agentID)
	case <-timeout.C:
		return dec, nil
	}
}
