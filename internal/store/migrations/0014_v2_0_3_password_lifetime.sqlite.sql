-- ============================================================================
-- 2.0.3 migration: previous passwords, age of a password, new password at the first
-- sign-in, and limits on the failed sign-ins (#74).
-- ----------------------------------------------------------------------------
-- The age of the passwords that already exist starts at this update, not at their creation,
-- which is not known. password_history keeps hashes only.
-- ============================================================================
ALTER TABLE authentication_settings ADD COLUMN password_history INTEGER NOT NULL DEFAULT 0;
ALTER TABLE authentication_settings ADD COLUMN password_max_age_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE authentication_settings ADD COLUMN password_change_at_first_sign_in INTEGER NOT NULL DEFAULT 1;
ALTER TABLE authentication_settings ADD COLUMN login_max_attempts INTEGER NOT NULL DEFAULT 5;
ALTER TABLE authentication_settings ADD COLUMN login_max_attempts_per_address INTEGER NOT NULL DEFAULT 20;
ALTER TABLE authentication_settings ADD COLUMN login_window_minutes INTEGER NOT NULL DEFAULT 15;

ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN password_changed_at TIMESTAMP NULL;
UPDATE users SET password_changed_at = CURRENT_TIMESTAMP WHERE password_changed_at IS NULL;

CREATE TABLE IF NOT EXISTS password_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    password_hash TEXT NOT NULL,
    replaced_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_password_history_user ON password_history (user_id, id);

UPDATE dsc_infra_info SET db_version = '2.0.3', updated_at = CURRENT_TIMESTAMP WHERE id = 1;
