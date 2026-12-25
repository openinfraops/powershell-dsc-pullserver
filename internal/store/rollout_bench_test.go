package store

import (
	"database/sql"
	"fmt"
	"regexp"
	"testing"
)

// BenchmarkNameRuleCompiled measures nameMatchesRule with the regex cache warm:
// a name rule is compiled once per pattern, so repeated membership resolutions /
// pulls hit the cache instead of recompiling.
func BenchmarkNameRuleCompiled(b *testing.B) {
	nameMatchesRule("SRV-01", `^SRV-\d{2}$`) // prime the cache
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nameMatchesRule("SRV-01", `^SRV-\d{2}$`)
	}
}

// BenchmarkNameRuleRecompile measures the cost the cache removes: compiling the
// same (already-known) pattern from scratch on every call, as the pre-R4 pull did
// for every name rule on every request.
func BenchmarkNameRuleRecompile(b *testing.B) {
	full := `(?i)^SRV-\d{2}$`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		re, err := regexp.Compile(full)
		if err != nil {
			b.Fatal(err)
		}
		_ = re.MatchString("SRV-01")
	}
}

// BenchmarkComputeGroupProgressAggregated measures the per-ring aggregate query
// over the cached membership (agents.effective_group_id). Run against a larger
// fleet with:
//
//	go test -tags load -bench BenchmarkComputeGroupProgressAggregated -run '^$' ./internal/store/
func BenchmarkComputeGroupProgressAggregated(b *testing.B) {
	database := benchRolloutDB(b, 2000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := computeGroupProgressAggregated(database, 1); err != nil {
			b.Fatalf("computeGroupProgressAggregated: %v", err)
		}
	}
}

// benchRolloutDB builds a *testing.B-friendly in-memory rollout schema and seeds
// n agents into ring 1 (all applied+Success) so the aggregate query has real work.
func benchRolloutDB(b *testing.B, n int) *sql.DB {
	b.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		b.Fatalf("open sqlite: %v", err)
	}
	database.SetMaxOpenConns(8)
	b.Cleanup(func() { database.Close() })
	if err := Migrate(database, "sqlite"); err != nil {
		b.Fatalf("Migrate: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`); err != nil {
		b.Fatalf("seed group: %v", err)
	}
	ck := currentChecksumForConfig(database, "cfg-common")
	if ck == "" {
		if _, err := database.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES (?, 'test', ?)`, "cfg-common", []byte("mof-content")); err != nil {
			b.Fatalf("seed config: %v", err)
		}
		ck = currentChecksumForConfig(database, "cfg-common")
	}
	for i := 0; i < n; i++ {
		if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, state, applied_config_checksum, effective_group_id) VALUES (?, ?, 'Success', ?, 1)`, fmt.Sprintf("agent-%d", i), "node", ck); err != nil {
			b.Fatalf("seed agent: %v", err)
		}
	}
	return database
}
