-- Migration v1.12.0: fast, indexed API-token verification.
--
-- Adds the token_sha256 column (and a unique index) to user_api_tokens so that
-- CheckAPIToken can verify an API token with a single O(1) indexed lookup on its
-- SHA-256 digest, instead of iterating over every active token with an expensive
-- bcrypt comparison on each request. The old O(N) bcrypt scan allowed an
-- unauthenticated client to exhaust CPU in proportion to the number of active
-- tokens (DoS).
--
-- The schema (schema_mssql.sql / schema_sqlite.sql) creates the new column/index
-- via CREATE TABLE; this script is provided for existing deployments that want
-- to materialize it without relying solely on EnsureAPITokenSchema at startup.
--
-- Existing rows keep a NULL token_sha256 and are lazily migrated to the fast
-- path the first time they are successfully presented (see CheckAPIToken).

IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'user_api_tokens' AND COLUMN_NAME = 'token_sha256')
    ALTER TABLE user_api_tokens ADD token_sha256 NVARCHAR(64) NULL;
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_user_api_tokens_sha256' AND object_id = OBJECT_ID('user_api_tokens'))
    CREATE UNIQUE INDEX idx_user_api_tokens_sha256 ON user_api_tokens(token_sha256) WHERE token_sha256 IS NOT NULL;

IF EXISTS (SELECT 1 FROM dsc_infra_info WHERE id = 1)
    UPDATE dsc_infra_info SET db_version = '1.12.0', updated_at = GETUTCDATE() WHERE id = 1;
ELSE
    INSERT INTO dsc_infra_info (id, web_version, db_version, updated_at) VALUES (1, '1.12.0', '1.12.0', GETUTCDATE());
