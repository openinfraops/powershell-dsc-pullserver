package store

import (
	"database/sql"
	"testing"
)

func readApplyState(t *testing.T, db *sql.DB, agentID string) string {
	t.Helper()
	var state string
	if err := db.QueryRow(`SELECT config_apply_state FROM agents WHERE agent_id = ?`, agentID).Scan(&state); err != nil {
		t.Fatalf("read config_apply_state for %s: %v", agentID, err)
	}
	return state
}

// TestConfigApplyState covers the pure derivation (applied | failed | pending |
// unknown) that the report write path and the backfill both use. In particular a
// Success for an older MOF (reported != target) must NEVER move a node away from
// pending.
func TestConfigApplyState(t *testing.T) {
	cases := []struct {
		reported, target string
		ok               bool
		want             string
	}{
		{"CK", "CK", true, ConfigApplyStateApplied},
		{"CK", "CK", false, ConfigApplyStateFailed},
		{"OLD", "CK", true, ConfigApplyStatePending},
		{"OLD", "CK", false, ConfigApplyStatePending},
		{"CK", "", true, ConfigApplyStateUnknown}, // no target linked
		{"", "", true, ConfigApplyStateUnknown},   // no checksum, no target
		{"", "CK", true, ConfigApplyStatePending}, // target exists, not reported
	}
	for _, c := range cases {
		if got := configApplyState(c.reported, c.target, c.ok); got != c.want {
			t.Errorf("configApplyState(%q, %q, %v) = %q, want %q", c.reported, c.target, c.ok, got, c.want)
		}
	}
}

// TestSetAgentAppliedConfigTx_StateTransitions drives the write path that
// SendReport uses, for the maintainer's scenario: a node on v1 reports Success
// for v1 while the target is already v2 -> it must stay pending, not become
// applied. Then it reports the v2 checksum -> applied. A Failure for the target
// -> failed; a later Success -> applied again.
func TestSetAgentAppliedConfigTx_StateTransitions(t *testing.T) {
	db := setupRolloutDB(t)
	ck1 := seedConfig(t, db, "cfg", "v1")
	ck2 := seedConfig(t, db, "cfg", "v2")
	rolloutSeedAgent(t, db, "a1", "n1", "cfg", "", "Success")

	apply := func(reportedChecksum string, reportedOK bool) {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		if err := SetAgentAppliedConfigTx(tx, "sqlite", "a1", "cfg", reportedChecksum, reportedOK); err != nil {
			_ = tx.Rollback()
			t.Fatalf("SetAgentAppliedConfigTx: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit tx: %v", err)
		}
	}

	// Reported v1 (old) with Success while target is v2 -> stays pending.
	apply(ck1, true)
	if got := readApplyState(t, db, "a1"); got != ConfigApplyStatePending {
		t.Fatalf("old-MOF success should stay pending, got %q", got)
	}

	// Reported v2 (target) with Success -> applied.
	apply(ck2, true)
	if got := readApplyState(t, db, "a1"); got != ConfigApplyStateApplied {
		t.Fatalf("target success should be applied, got %q", got)
	}

	// Reported v2 (target) with Failure -> failed.
	apply(ck2, false)
	if got := readApplyState(t, db, "a1"); got != ConfigApplyStateFailed {
		t.Fatalf("target failure should be failed, got %q", got)
	}

	// Reported v2 (target) with Success again -> applied.
	apply(ck2, true)
	if got := readApplyState(t, db, "a1"); got != ConfigApplyStateApplied {
		t.Fatalf("target success after failure should be applied, got %q", got)
	}

	// The applied_config_checksum is always recorded, even when the target does
	// not match (this is the "recorded with or without rollout" guarantee).
	var appliedCk string
	if err := db.QueryRow(`SELECT applied_config_checksum FROM agents WHERE agent_id = ?`, "a1").Scan(&appliedCk); err != nil {
		t.Fatalf("read applied checksum: %v", err)
	}
	if appliedCk != ck2 {
		t.Fatalf("applied_config_checksum = %q, want %q", appliedCk, ck2)
	}
}

// TestBackfillConfigApplyState verifies the startup backfill: applied when the
// stored applied checksum equals the current target, pending when a config is
// linked (and it differs / is empty), unknown when no config is linked. A second
// run must change nothing (idempotent).
func TestBackfillConfigApplyState(t *testing.T) {
	db := setupRolloutDB(t)
	ck := seedConfig(t, db, "cfg", "v1")

	// a1: applied checksum matches target -> applied.
	rolloutSeedAgent(t, db, "a1", "n1", "cfg", ck, "Success")
	// a2: linked config but no applied checksum -> pending.
	rolloutSeedAgent(t, db, "a2", "n2", "cfg", "", "Success")
	// a3: no config, no applied checksum -> unknown.
	rolloutSeedAgent(t, db, "a3", "n3", "", "", "Success")
	// a4: target applied but the last report failed -> failed.
	rolloutSeedAgent(t, db, "a4", "n4", "cfg", ck, "Failure")
	// a5: pre-enrolled -> unknown, whatever is linked.
	rolloutSeedAgent(t, db, "a5", "n5", "cfg", "", "waiting_for_registration")

	// Same order as InitDB: the checksums are filled first.
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("backfill mof_sha256: %v", err)
	}
	if err := BackfillConfigApplyState(db, "sqlite"); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	for id, want := range map[string]string{
		"a1": ConfigApplyStateApplied,
		"a2": ConfigApplyStatePending,
		"a3": ConfigApplyStateUnknown,
		"a4": ConfigApplyStateFailed,
		"a5": ConfigApplyStateUnknown,
	} {
		if got := readApplyState(t, db, id); got != want {
			t.Errorf("%s config_apply_state = %q, want %q", id, got, want)
		}
	}

	// Idempotent: a second run changes nothing.
	if err := BackfillConfigApplyState(db, "sqlite"); err != nil {
		t.Fatalf("second backfill: %v", err)
	}
	for id, want := range map[string]string{
		"a1": ConfigApplyStateApplied,
		"a2": ConfigApplyStatePending,
		"a3": ConfigApplyStateUnknown,
	} {
		if got := readApplyState(t, db, id); got != want {
			t.Errorf("after second backfill %s = %q, want %q", id, got, want)
		}
	}
}

// TestConfigApplyStateBackfillSkippedAfterTransition verifies that a row whose
// config_apply_state was already transitioned (config_apply_checked_at set) is
// not overwritten by a later backfill run.
func TestConfigApplyStateBackfillSkippedAfterTransition(t *testing.T) {
	db := setupRolloutDB(t)
	ck := seedConfig(t, db, "cfg", "v1")
	rolloutSeedAgent(t, db, "a1", "n1", "cfg", ck, "Success")

	tx, _ := db.Begin()
	if err := SetAgentAppliedConfigTx(tx, "sqlite", "a1", "cfg", ck, true); err != nil {
		_ = tx.Rollback()
		t.Fatalf("SetAgentAppliedConfigTx: %v", err)
	}
	_ = tx.Commit()

	// Deliberately corrupt the state, then run the backfill: because
	// config_apply_checked_at is now set, the backfill must NOT overwrite it.
	if _, err := db.Exec(`UPDATE agents SET config_apply_state = 'failed' WHERE agent_id = ?`, "a1"); err != nil {
		t.Fatalf("corrupt state: %v", err)
	}
	if err := BackfillConfigApplyState(db, "sqlite"); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if got := readApplyState(t, db, "a1"); got != ConfigApplyStateFailed {
		t.Fatalf("backfill overwrote a transitioned row: got %q, want 'failed'", got)
	}
}
