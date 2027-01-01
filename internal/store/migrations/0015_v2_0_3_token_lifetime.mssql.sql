-- ============================================================================
-- 2.0.3 migration: every API token has an expiry date (#75).
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================
IF COL_LENGTH('authentication_settings', 'api_token_max_days') IS NULL
    ALTER TABLE authentication_settings ADD api_token_max_days INT NOT NULL DEFAULT 365;
GO
IF COL_LENGTH('user_api_tokens', 'expires_at') IS NULL
    ALTER TABLE user_api_tokens ADD expires_at DATETIME2 NULL;
GO
IF COL_LENGTH('user_api_tokens', 'last_used_at') IS NULL
    ALTER TABLE user_api_tokens ADD last_used_at DATETIME2 NULL;
GO
UPDATE user_api_tokens SET expires_at = DATEADD(day, 365, GETUTCDATE()) WHERE expires_at IS NULL;
GO

UPDATE dsc_infra_info SET db_version = '2.0.3', updated_at = GETUTCDATE() WHERE id = 1;
GO
