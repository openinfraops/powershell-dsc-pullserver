-- ============================================================================
-- 2.0.3 migration: previous passwords, age of a password, new password at the first
-- sign-in, and limits on the failed sign-ins (#74).
-- ----------------------------------------------------------------------------
-- SQL Server variant. See the SQLite header comment for the full rationale.
-- ============================================================================
IF COL_LENGTH('authentication_settings', 'password_history') IS NULL
    ALTER TABLE authentication_settings ADD
        password_history INT NOT NULL DEFAULT 0,
        password_max_age_days INT NOT NULL DEFAULT 0,
        password_change_at_first_sign_in BIT NOT NULL DEFAULT 1,
        login_max_attempts INT NOT NULL DEFAULT 5,
        login_max_attempts_per_address INT NOT NULL DEFAULT 20,
        login_window_minutes INT NOT NULL DEFAULT 15;
GO
IF COL_LENGTH('users', 'must_change_password') IS NULL
    ALTER TABLE users ADD must_change_password BIT NOT NULL DEFAULT 0;
GO
IF COL_LENGTH('users', 'password_changed_at') IS NULL
    ALTER TABLE users ADD password_changed_at DATETIME2 NULL;
GO
UPDATE users SET password_changed_at = GETUTCDATE() WHERE password_changed_at IS NULL;
GO
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='password_history' AND xtype='U')
CREATE TABLE password_history (
    id INT IDENTITY(1,1) PRIMARY KEY,
    user_id INT NOT NULL,
    password_hash NVARCHAR(255) NOT NULL,
    replaced_at DATETIME2 NOT NULL DEFAULT GETUTCDATE()
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'idx_password_history_user')
    CREATE INDEX idx_password_history_user ON password_history (user_id, id);
GO

UPDATE dsc_infra_info SET db_version = '2.0.3', updated_at = GETUTCDATE() WHERE id = 1;
GO
