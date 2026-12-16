package db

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
//	go test -tags load -bench BenchmarkComputeGroupProgressAggregated -run '^$' ./internal/db/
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
	stmts := []string{
		`CREATE TABLE agents (agent_id TEXT PRIMARY KEY, deleted_at TIMESTAMP NULL, node_name TEXT, state TEXT, maintenance INTEGER NOT NULL DEFAULT 0, applied_config_checksum TEXT, effective_group_id INTEGER NULL)`,
		`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT, PRIMARY KEY (agent_id, configuration_name))`,
		`CREATE TABLE configuration_model (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, mof_file BLOB NOT NULL)`,
		`CREATE TABLE deployment_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT, position INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE agent_group_assignments (agent_id TEXT PRIMARY KEY, group_id INTEGER NOT NULL, reason TEXT, forced_by TEXT, forced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE group_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER NOT NULL, match_on TEXT NOT NULL DEFAULT 'name', name_pattern TEXT, tag_key TEXT, tag_value TEXT, priority INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1)`,
		`CREATE TABLE agent_tags (agent_id TEXT, tag_key TEXT, tag_value TEXT, PRIMARY KEY (agent_id, tag_key, tag_value))`,
		`CREATE TABLE dsc_settings (id INTEGER PRIMARY KEY CHECK (id = 1))`,
		`INSERT INTO dsc_settings (id) VALUES (1)`,
	}
	for _, s := range stmts {
		if _, err := database.Exec(s); err != nil {
			b.Fatalf("exec %q: %v", s, err)
		}
	}
	if err := EnsureDscSettingsSchema(database, "sqlite"); err != nil {
		b.Fatalf("EnsureDscSettingsSchema: %v", err)
	}
	if err := EnsureRolloutSchema(database, "sqlite"); err != nil {
		b.Fatalf("EnsureRolloutSchema: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO deployment_groups (id, name, position) VALUES (1, 'ring-1', 1)`); err != nil {
		b.Fatalf("seed group: %v", err)
	}
	ck := currentChecksumForConfig(database, "cfg-common")
	if ck == "" {
		if _, err := database.Exec(`INSERT INTO configuration_model (name, mof_file) VALUES (?, ?)`, "cfg-common", []byte("mof-content")); err != nil {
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
