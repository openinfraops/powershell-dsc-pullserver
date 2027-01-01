-- ============================================================================
-- 2.0.3 migration: every API token has an expiry date (#75).
-- ----------------------------------------------------------------------------
-- The lifetime of the tokens that already exist starts at this update, not at their
-- creation: the oldest ones would stop at once, with the scripts that use them.
-- ============================================================================
ALTER TABLE authentication_settings ADD COLUMN api_token_max_days INTEGER NOT NULL DEFAULT 365;

ALTER TABLE user_api_tokens ADD COLUMN expires_at TIMESTAMP NULL;
ALTER TABLE user_api_tokens ADD COLUMN last_used_at TIMESTAMP NULL;
UPDATE user_api_tokens SET expires_at = datetime('now', '+365 days') WHERE expires_at IS NULL;

UPDATE dsc_infra_info SET db_version = '2.0.3', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
