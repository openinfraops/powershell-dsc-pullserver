-- Migration v1.16.0: retire the legacy API-token verification path.
--
-- API tokens are now verified by a single indexed lookup on token_sha256; the
-- legacy bcrypt fallback (tokens created before token_sha256 existed, which only
-- carry a bcrypt token_hash) has been removed from the verification code. Any
-- token that still lacks a token_sha256 digest can no longer be validated, so it
-- is revoked here. The unused bcrypt token_hash column is then dropped. The Go
-- startup path performs the same revoke and column drop automatically
-- (RevokeLegacyAPITokens / DropLegacyAPITokenHashColumn), so this script is for
-- an operator who applies migrations manually on an existing database. Affected
-- users must create a new token.

-- 1. Revoke active tokens without a token_sha256 digest.
UPDATE user_api_tokens
SET is_active = 0, revoked_at = GETUTCDATE()
WHERE token_sha256 IS NULL AND is_active = 1 AND revoked_at IS NULL;

-- 2. Drop the retired bcrypt token_hash column (never read since the SHA-256
-- lookup replaced the bcrypt verification path). SQL Server: a guarded DROP.
IF EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'user_api_tokens' AND COLUMN_NAME = 'token_hash')
    ALTER TABLE user_api_tokens DROP COLUMN token_hash;

-- 3. Bump the stored database version (see migration_v1.15.1.sql).
IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.16.0', updated_at = GETUTCDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.16.0', '1.16.0', GETUTCDATE());
