-- ============================================================================
-- 2.0.0-rc4 migration: console sessions recorded on the server.
-- ----------------------------------------------------------------------------
-- A console token was accepted until its expiry, even after a logout or a
-- password change. Each login now has a row here and the token carries its id:
-- a token whose row is gone is refused. expires_at is the absolute maximum of the
-- session; it only serves to remove old rows (the token carries its own expiry).
--
-- Tokens issued before this migration have no row: users sign in again once.
-- ============================================================================
CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at);

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.0', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
