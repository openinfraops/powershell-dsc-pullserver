package db

import (
	"database/sql"
	"strings"
)

// EnsureRolloutSchema adds the progressive-rollout schema to already-created
// databases (CREATE TABLE IF NOT EXISTS does not modify existing tables or add
// new tables on databases that predate the feature). It is idempotent: every
// step skips when the column / table / index already exists.
//
// It adds the per-agent applied/served version columns, the group gate_enabled
// flag, the dependency DAG, the per-group rollout policy, the materialized gate
// state and the append-only gate event history.
func EnsureRolloutSchema(database *sql.DB, driver string) error {
	if driver == "mssql" || driver == "sqlserver" {
		if err := ensureRolloutSchemaMSSQL(database); err != nil {
			return err
		}
		return nil
	}
	return ensureRolloutSchemaSQLite(database)
}

func ensureRolloutSchemaSQLite(database *sql.DB) error {
	// Agents: per-node served/applied version tracking.
	for _, col := range []struct {
		name, ddl string
	}{
		{"served_config_name", `ALTER TABLE agents ADD COLUMN served_config_name TEXT NULL`},
		{"served_config_checksum", `ALTER TABLE agents ADD COLUMN served_config_checksum TEXT NULL`},
		{"applied_config_name", `ALTER TABLE agents ADD COLUMN applied_config_name TEXT NULL`},
		{"applied_config_checksum", `ALTER TABLE agents ADD COLUMN applied_config_checksum TEXT NULL`},
		{"applied_at", `ALTER TABLE agents ADD COLUMN applied_at TIMESTAMP NULL`},
		// Cached effective group (deployment ring) of an agent, resolved from the
		// membership rules. NULL = no effective group (orphan). It lets the pull
		// path read the group as a single column read instead of re-evaluating
		// every rule / recompiling every name regex on each pull.
		{"effective_group_id", `ALTER TABLE agents ADD COLUMN effective_group_id INTEGER NULL`},
		// Quarantine: an agent with no tag (R3) is not served any configuration.
		// It is the default landing state for a newly-registered node; only an
		// admin forcing it into a ring (with a justification) or a matching
		// tag/tag+name rule moves it out. 0 = not quarantined.
		{"quarantined", `ALTER TABLE agents ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0`},
	} {
		if err := addColumnSQLite(database, "agents", col.name, col.ddl); err != nil {
			return err
		}
	}
	if _, err := database.Exec(`CREATE INDEX IF NOT EXISTS idx_agents_effective_group ON agents(effective_group_id)`); err != nil {
		return err
	}
	if err := addColumnSQLite(database, "deployment_groups", "gate_enabled", `ALTER TABLE deployment_groups ADD COLUMN gate_enabled INTEGER NOT NULL DEFAULT 1`); err != nil {
		return err
	}

	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS group_dependencies (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			group_id INTEGER NOT NULL,
			depends_on_group_id INTEGER NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE (group_id, depends_on_group_id),
			FOREIGN KEY (group_id) REFERENCES deployment_groups(id),
			FOREIGN KEY (depends_on_group_id) REFERENCES deployment_groups(id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_group_dependencies_group ON group_dependencies(group_id)`,
		`CREATE TABLE IF NOT EXISTS group_rollout_policy (
			group_id INTEGER PRIMARY KEY,
			gate_enabled INTEGER NOT NULL DEFAULT 1,
			promotion_mode TEXT NOT NULL DEFAULT 'automatic',
			promotion_percent REAL NOT NULL DEFAULT 100,
			failure_tolerance_percent REAL NOT NULL DEFAULT 10,
			observation_minutes INTEGER NOT NULL DEFAULT 0,
			empty_dependency TEXT NOT NULL DEFAULT 'block',
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
		)`,
		`CREATE TABLE IF NOT EXISTS group_gate (
			group_id INTEGER PRIMARY KEY,
			state TEXT NOT NULL DEFAULT 'open',
			version TEXT,
			config_revision INTEGER NOT NULL DEFAULT 0,
			percent REAL NOT NULL DEFAULT 100,
			applied_members INTEGER NOT NULL DEFAULT 0,
			validated_members INTEGER NOT NULL DEFAULT 0,
			total_members INTEGER NOT NULL DEFAULT 0,
			blocking_group_id INTEGER,
			blocking_reason TEXT,
			missing_nodes TEXT,
			forced_version TEXT,
			forced_by TEXT,
			forced_reason TEXT,
			forced_at TIMESTAMP,
			frozen_manually INTEGER NOT NULL DEFAULT 0,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
		)`,
		`CREATE TABLE IF NOT EXISTS group_gate_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			group_id INTEGER NOT NULL,
			action TEXT NOT NULL,
			reason TEXT,
			actor TEXT,
			version TEXT,
			percent REAL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_group_gate_events_group ON group_gate_events(group_id, created_at)`,
		// Partie B.1 — version-scoped deployment window: the pinned set of ring
		// members recorded when a ring starts deploying a new version, giving a
		// stable denominator for the promotion ratio (a node added/removed during
		// the roll does not change it).
		`CREATE TABLE IF NOT EXISTS ring_deployment_members (
			group_id INTEGER NOT NULL,
			version TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			PRIMARY KEY (group_id, version, agent_id),
			FOREIGN KEY (group_id) REFERENCES deployment_groups(id),
			FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ring_deployment_members_group ON ring_deployment_members(group_id, version)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			return err
		}
	}
	// Existing (already-created) group_gate tables predate the manual-freeze
	// marker; add it idempotently so a deployed DB picks up the flag.
	if err := addColumnSQLite(database, "group_gate", "frozen_manually", `ALTER TABLE group_gate ADD COLUMN frozen_manually INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	// group_rollout_policy predates the empty_dependency policy; add it.
	if err := addColumnSQLite(database, "group_rollout_policy", "empty_dependency", `ALTER TABLE group_rollout_policy ADD COLUMN empty_dependency TEXT NOT NULL DEFAULT 'block'`); err != nil {
		return err
	}
	// Partie B.1 — group_gate carries the version of the deployment window
	// currently pinned (see ring_deployment_members). NULL = no open window.
	if err := addColumnSQLite(database, "group_gate", "deploying_version", `ALTER TABLE group_gate ADD COLUMN deploying_version TEXT NULL`); err != nil {
		return err
	}
	// R10 — group_gate stamps the global configuration revision the decision was
	// computed for, so the pull path can reject a decision that predates a
	// published version at O(1) cost (instead of recomputing the ring version per
	// pull). Legacy rows get the default 0.
	if err := addColumnSQLite(database, "group_gate", "config_revision", `ALTER TABLE group_gate ADD COLUMN config_revision INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	// R3 — a membership rule based on the node name only is no longer allowed
	// (the node declares its own name at registration). Convert legacy `name`
	// rules to `both`: the name pattern is kept, but a rule now only matches
	// when the node also carries a tag (so it is inert until an admin adds a
	// tag key/value). Idempotent: after the first pass there are no `name`
	// rows left.
	if _, err := database.Exec(`UPDATE group_rules SET match_on = 'both' WHERE match_on = 'name'`); err != nil {
		return err
	}
	return nil
}

func ensureRolloutSchemaMSSQL(database *sql.DB) error {
	for _, col := range []struct {
		name, guard string
	}{
		{"served_config_name", `IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'served_config_name') ALTER TABLE agents ADD served_config_name NVARCHAR(255) NULL`},
		{"served_config_checksum", `IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'served_config_checksum') ALTER TABLE agents ADD served_config_checksum NVARCHAR(128) NULL`},
		{"applied_config_name", `IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_config_name') ALTER TABLE agents ADD applied_config_name NVARCHAR(255) NULL`},
		{"applied_config_checksum", `IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_config_checksum') ALTER TABLE agents ADD applied_config_checksum NVARCHAR(128) NULL`},
		{"applied_at", `IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'applied_at') ALTER TABLE agents ADD applied_at DATETIME NULL`},
		{"effective_group_id", `IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'effective_group_id') ALTER TABLE agents ADD effective_group_id INT NULL`},
		{"quarantined", `IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'agents' AND COLUMN_NAME = 'quarantined') ALTER TABLE agents ADD quarantined BIT NOT NULL DEFAULT 0`},
		{"gate_enabled", `IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'deployment_groups' AND COLUMN_NAME = 'gate_enabled') ALTER TABLE deployment_groups ADD gate_enabled BIT NOT NULL DEFAULT 1`},
	} {
		if _, err := database.Exec(col.guard); err != nil {
			return err
		}
	}
	if _, err := database.Exec(`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_agents_effective_group' AND object_id = OBJECT_ID('agents')) CREATE INDEX idx_agents_effective_group ON agents(effective_group_id)`); err != nil {
		return err
	}

	for _, stmt := range []string{
		`IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_dependencies' AND xtype='U') CREATE TABLE group_dependencies (
			id INT IDENTITY(1,1) PRIMARY KEY,
			group_id INT NOT NULL,
			depends_on_group_id INT NOT NULL,
			created_at DATETIME DEFAULT GETUTCDATE(),
			CONSTRAINT uq_group_dependencies UNIQUE (group_id, depends_on_group_id),
			CONSTRAINT fk_group_dependencies_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id),
			CONSTRAINT fk_group_dependencies_dep FOREIGN KEY (depends_on_group_id) REFERENCES deployment_groups(id)
		)`,
		`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_group_dependencies_group' AND object_id = OBJECT_ID('group_dependencies')) CREATE INDEX idx_group_dependencies_group ON group_dependencies(group_id)`,
		`IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_rollout_policy' AND xtype='U') CREATE TABLE group_rollout_policy (
			group_id INT PRIMARY KEY,
			gate_enabled BIT NOT NULL DEFAULT 1,
			promotion_mode NVARCHAR(20) NOT NULL DEFAULT 'automatic',
			promotion_percent FLOAT NOT NULL DEFAULT 100,
			failure_tolerance_percent FLOAT NOT NULL DEFAULT 10,
			observation_minutes INT NOT NULL DEFAULT 0,
			empty_dependency NVARCHAR(10) NOT NULL DEFAULT 'block',
			updated_at DATETIME DEFAULT GETUTCDATE(),
			CONSTRAINT fk_group_rollout_policy_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
		)`,
		`IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_gate' AND xtype='U') CREATE TABLE group_gate (
			group_id INT PRIMARY KEY,
			state NVARCHAR(32) NOT NULL DEFAULT 'open',
			version NVARCHAR(128) NULL,
			config_revision INT NOT NULL DEFAULT 0,
			percent FLOAT NOT NULL DEFAULT 100,
			applied_members INT NOT NULL DEFAULT 0,
			validated_members INT NOT NULL DEFAULT 0,
			total_members INT NOT NULL DEFAULT 0,
			blocking_group_id INT NULL,
			blocking_reason NVARCHAR(MAX) NULL,
			missing_nodes NVARCHAR(MAX) NULL,
			forced_version NVARCHAR(128) NULL,
			forced_by NVARCHAR(255) NULL,
			forced_reason NVARCHAR(MAX) NULL,
			forced_at DATETIME NULL,
			frozen_manually BIT NOT NULL DEFAULT 0,
			updated_at DATETIME DEFAULT GETUTCDATE(),
			CONSTRAINT fk_group_gate_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
		)`,
		`IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='group_gate_events' AND xtype='U') CREATE TABLE group_gate_events (
			id INT IDENTITY(1,1) PRIMARY KEY,
			group_id INT NOT NULL,
			action NVARCHAR(64) NOT NULL,
			reason NVARCHAR(MAX) NULL,
			actor NVARCHAR(255) NULL,
			version NVARCHAR(128) NULL,
			percent FLOAT NULL,
			created_at DATETIME DEFAULT GETUTCDATE(),
			CONSTRAINT fk_group_gate_events_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id)
		)`,
		`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_group_gate_events_group' AND object_id = OBJECT_ID('group_gate_events')) CREATE INDEX idx_group_gate_events_group ON group_gate_events(group_id, created_at)`,
		// Partie B.1 — version-scoped deployment window (see the SQLite remark).
		`IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='ring_deployment_members' AND xtype='U') CREATE TABLE ring_deployment_members (
			group_id INT NOT NULL,
			version NVARCHAR(128) NOT NULL,
			agent_id NVARCHAR(255) NOT NULL,
			CONSTRAINT pk_ring_deployment_members PRIMARY KEY (group_id, version, agent_id),
			CONSTRAINT fk_ring_deployment_members_group FOREIGN KEY (group_id) REFERENCES deployment_groups(id),
			CONSTRAINT fk_ring_deployment_members_agent FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
		)`,
		`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_ring_deployment_members_group' AND object_id = OBJECT_ID('ring_deployment_members')) CREATE INDEX idx_ring_deployment_members_group ON ring_deployment_members(group_id, version)`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			return err
		}
	}
	if _, err := database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_gate' AND COLUMN_NAME = 'frozen_manually') ALTER TABLE group_gate ADD frozen_manually BIT NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if _, err := database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_rollout_policy' AND COLUMN_NAME = 'empty_dependency') ALTER TABLE group_rollout_policy ADD empty_dependency NVARCHAR(10) NOT NULL DEFAULT 'block'`); err != nil {
		return err
	}
	if _, err := database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_gate' AND COLUMN_NAME = 'deploying_version') ALTER TABLE group_gate ADD deploying_version NVARCHAR(128) NULL`); err != nil {
		return err
	}
	if _, err := database.Exec(`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'group_gate' AND COLUMN_NAME = 'config_revision') ALTER TABLE group_gate ADD config_revision INT NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	// R3 — no rule based on the node name only (see the SQLite remark).
	if _, err := database.Exec(`UPDATE group_rules SET match_on = 'both' WHERE match_on = 'name'`); err != nil {
		return err
	}
	return nil
}

// addColumnSQLite adds a column to a table if it does not already exist,
// swallowing the "duplicate column name" error (SQLite has no ADD COLUMN IF NOT
// EXISTS).
func addColumnSQLite(database *sql.DB, table, column, ddl string) error {
	_, err := database.Exec(ddl)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		return nil
	}
	return err
}
