-- ============================================================================
-- 2.0.1 migration: identity of a node that never changes.
-- ----------------------------------------------------------------------------
-- agents.internal_dsc_id is a random UUID. agent_id changes when a pre-enrolled
-- node registers, or when a node registers again with another identity: this one
-- follows the node. SQLite cannot add a column with a computed default, so a
-- trigger gives its value to each new node.
-- ============================================================================
ALTER TABLE agents ADD COLUMN internal_dsc_id TEXT NULL;

UPDATE agents SET internal_dsc_id = lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' || substr('89AB', 1 + (random() & 3), 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6)))
WHERE internal_dsc_id IS NULL;

CREATE TRIGGER IF NOT EXISTS trg_agents_internal_dsc_id AFTER INSERT ON agents
WHEN NEW.internal_dsc_id IS NULL
BEGIN
    UPDATE agents SET internal_dsc_id = lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' || substr('89AB', 1 + (random() & 3), 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6)))
    WHERE rowid = NEW.rowid;
END;

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.1', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
