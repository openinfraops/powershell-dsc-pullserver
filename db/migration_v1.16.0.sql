-- Migration v1.16.0: retire the legacy API-token verification path.
--
-- API tokens are now verified by a single indexed lookup on token_sha256; the
-- legacy bcrypt fallback (tokens created before token_sha256 existed, which only
-- carry a token_hash) has been removed from the verification code. Any token
-- that still lacks a token_sha256 digest can no longer be validated, so it is
-- revoked here. The Go startup path performs the same revoke automatically
-- (RevokeLegacyAPITokens), so this script is for an operator who applies
-- migrations manually on an existing database. The user must create a new token.

-- 1. Revoke active tokens without a token_sha256 digest.
UPDATE user_api_tokens
SET is_active = 0, revoked_at = GETUTCDATE()
WHERE token_sha256 IS NULL AND is_active = 1 AND revoked_at IS NULL;

-- 2. Bump the stored database version (see migration_v1.15.1.sql).
IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.16.0', updated_at = GETUTCDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.16.0', '1.16.0', GETUTCDATE());
