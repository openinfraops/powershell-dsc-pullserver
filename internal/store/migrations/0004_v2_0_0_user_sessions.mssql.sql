-- ============================================================================
-- 2.0.0-rc4 migration: console sessions recorded on the server.
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='user_sessions' AND xtype='U')
CREATE TABLE user_sessions (
    id NVARCHAR(64) NOT NULL PRIMARY KEY,
    user_id INT NOT NULL,
    created_at DATETIME2 NOT NULL,
    expires_at DATETIME2 NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
GO
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_user_sessions_user_id' AND object_id = OBJECT_ID('user_sessions'))
    CREATE INDEX idx_user_sessions_user_id ON user_sessions(user_id);
GO
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_user_sessions_expires_at' AND object_id = OBJECT_ID('user_sessions'))
    CREATE INDEX idx_user_sessions_expires_at ON user_sessions(expires_at);
GO

-- Every migration stamps the recorded schema version (read by the "About" page);
-- the release workflow requires it from the highest-numbered one.
UPDATE dsc_infra_info SET db_version = '2.0.0', updated_at = GETUTCDATE() WHERE id = 1;
GO
