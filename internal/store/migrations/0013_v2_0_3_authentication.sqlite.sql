-- ============================================================================
-- 2.0.3 migration: the rules for the passwords of the local accounts (#74).
-- ----------------------------------------------------------------------------
-- authentication_settings has one row (id = 1). The rules apply when a password is set:
-- the passwords that already exist keep working.
-- ============================================================================
CREATE TABLE IF NOT EXISTS authentication_settings (
    id INTEGER NOT NULL PRIMARY KEY,
    password_min_length INTEGER NOT NULL DEFAULT 12,
    password_require_upper INTEGER NOT NULL DEFAULT 0,
    password_require_lower INTEGER NOT NULL DEFAULT 0,
    password_require_digit INTEGER NOT NULL DEFAULT 0,
    password_require_special INTEGER NOT NULL DEFAULT 0,
    password_refuse_personal INTEGER NOT NULL DEFAULT 1
);
INSERT INTO authentication_settings (id) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM authentication_settings WHERE id = 1);

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.3', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
