-- ============================================================================
-- 2.0.3 migration: the rules for the passwords of the local accounts (#74).
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='authentication_settings' AND xtype='U')
CREATE TABLE authentication_settings (
    id INT NOT NULL PRIMARY KEY,
    password_min_length INT NOT NULL DEFAULT 12,
    password_require_upper BIT NOT NULL DEFAULT 0,
    password_require_lower BIT NOT NULL DEFAULT 0,
    password_require_digit BIT NOT NULL DEFAULT 0,
    password_require_special BIT NOT NULL DEFAULT 0,
    password_refuse_personal BIT NOT NULL DEFAULT 1
);
GO
IF NOT EXISTS (SELECT 1 FROM authentication_settings WHERE id = 1)
    INSERT INTO authentication_settings (id) VALUES (1);
GO

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.3', updated_at = GETUTCDATE() WHERE id = 1;
GO
