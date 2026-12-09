package db

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/cryptosecret"
)

// credentialEncryptionKey is the global AES-256 key used to encrypt the
// configuration-repository Git credential at rest. It is set once at startup
// from dsc_pullserver.credential_encryption_key (held outside the database) and
// never persisted. A nil key means the operator has not configured one: any
// attempt to store a non-empty credential fails closed, and a credential
// present in the database triggers a fatal startup error (see
// EncryptConfigurationRepoSecret).
var credentialEncryptionKey []byte

// SetCredentialEncryptionKey records the key used to encrypt/decrypt repository
// credentials at rest. It must be called once at startup, before any repository
// credential is loaded or saved.
func SetCredentialEncryptionKey(key []byte) {
	credentialEncryptionKey = key
}

// encryptAtRest returns value encrypted with the configured key. An empty value
// is returned unchanged. An already-encrypted value is returned unchanged (so a
// re-save does not double-encrypt). A non-empty value with no key configured
// fails, so a plaintext credential can never be persisted without a key.
func encryptAtRest(value string) (string, error) {
	if value == "" || cryptosecret.IsEncrypted(value) {
		return value, nil
	}
	if credentialEncryptionKey == nil {
		return "", errors.New("dsc_pullserver.credential_encryption_key is not set; cannot store a repository credential")
	}
	return cryptosecret.Encrypt(credentialEncryptionKey, value)
}

// decryptAtRest reverses encryptAtRest. Empty and legacy-plaintext values are
// returned unchanged (a legacy value is later migrated by
// EncryptConfigurationRepoSecret).
func decryptAtRest(value string) (string, error) {
	if value == "" || !cryptosecret.IsEncrypted(value) {
		return value, nil
	}
	if credentialEncryptionKey == nil {
		return "", errors.New("dsc_pullserver.credential_encryption_key is not set; cannot decrypt the stored repository credential")
	}
	return cryptosecret.Decrypt(credentialEncryptionKey, value)
}

type ConfigurationRepoSettings struct {
	Enabled                   bool   `json:"enable_configuration_repo_sync"`
	URL                       string `json:"configuration_repo_url"`
	Branch                    string `json:"configuration_repo_branch"`
	Directory                 string `json:"configuration_repo_directory"`
	CompilerScript            string `json:"configuration_compiler_script"`
	PowerShellExecutable      string `json:"configuration_powershell_executable"`
	RepositoryUsername        string `json:"configuration_repo_username"`
	RepositoryPassword        string `json:"configuration_repo_password"`
	SyncIntervalMins          int    `json:"configuration_repo_sync_interval_mins"`
	CompileOnNodeRegistration bool   `json:"compile_configuration_on_node_registration"`
	LegacyImported            bool   `json:"-"`
}

func GetConfigurationRepoSettings(database *sql.DB) (ConfigurationRepoSettings, error) {
	var settings ConfigurationRepoSettings
	err := database.QueryRow(`SELECT enabled, repository_url, branch, checkout_directory, compiler_script, powershell_executable, repository_username, repository_password, sync_interval_mins, compile_on_node_registration, legacy_imported FROM configuration_repo_settings WHERE id = 1`).Scan(
		&settings.Enabled,
		&settings.URL,
		&settings.Branch,
		&settings.Directory,
		&settings.CompilerScript,
		&settings.PowerShellExecutable,
		&settings.RepositoryUsername,
		&settings.RepositoryPassword,
		&settings.SyncIntervalMins,
		&settings.CompileOnNodeRegistration,
		&settings.LegacyImported,
	)
	if err != nil {
		return settings, err
	}
	settings.RepositoryPassword, err = decryptAtRest(settings.RepositoryPassword)
	return settings, err
}

func SaveConfigurationRepoSettings(database *sql.DB, driver string, settings ConfigurationRepoSettings) error {
	nowExpr := NowExpr(driver)
	// Encrypt the credential at rest before it touches the database. An empty
	// value is left empty; an already-encrypted value is not double-encrypted.
	password, passErr := encryptAtRest(settings.RepositoryPassword)
	if passErr != nil {
		return passErr
	}
	settings.RepositoryPassword = password
	if driver == "mssql" || driver == "sqlserver" {
		_, err := database.Exec(`IF EXISTS (SELECT 1 FROM configuration_repo_settings WHERE id = 1)
UPDATE configuration_repo_settings SET enabled = ?, repository_url = ?, branch = ?, checkout_directory = ?, compiler_script = ?, powershell_executable = ?, repository_username = ?, repository_password = ?, sync_interval_mins = ?, compile_on_node_registration = ?, legacy_imported = ?, updated_at = `+nowExpr+` WHERE id = 1
ELSE
INSERT INTO configuration_repo_settings (id, enabled, repository_url, branch, checkout_directory, compiler_script, powershell_executable, repository_username, repository_password, sync_interval_mins, compile_on_node_registration, legacy_imported) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			settings.Enabled, settings.URL, settings.Branch, settings.Directory, settings.CompilerScript, settings.PowerShellExecutable, settings.RepositoryUsername, settings.RepositoryPassword, settings.SyncIntervalMins, settings.CompileOnNodeRegistration, settings.LegacyImported,
			settings.Enabled, settings.URL, settings.Branch, settings.Directory, settings.CompilerScript, settings.PowerShellExecutable, settings.RepositoryUsername, settings.RepositoryPassword, settings.SyncIntervalMins, settings.CompileOnNodeRegistration, settings.LegacyImported,
		)
		return err
	}
	_, err := database.Exec(`INSERT INTO configuration_repo_settings (id, enabled, repository_url, branch, checkout_directory, compiler_script, powershell_executable, repository_username, repository_password, sync_interval_mins, compile_on_node_registration, legacy_imported, updated_at)
VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, `+nowExpr+`)
ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, repository_url = excluded.repository_url, branch = excluded.branch, checkout_directory = excluded.checkout_directory, compiler_script = excluded.compiler_script, powershell_executable = excluded.powershell_executable, repository_username = excluded.repository_username, repository_password = excluded.repository_password, sync_interval_mins = excluded.sync_interval_mins, compile_on_node_registration = excluded.compile_on_node_registration, legacy_imported = excluded.legacy_imported, updated_at = `+nowExpr+``,
		settings.Enabled, settings.URL, settings.Branch, settings.Directory, settings.CompilerScript, settings.PowerShellExecutable, settings.RepositoryUsername, settings.RepositoryPassword, settings.SyncIntervalMins, settings.CompileOnNodeRegistration, settings.LegacyImported,
	)
	return err
}

func InitializeConfigurationRepoSettings(database *sql.DB, driver string, legacy ConfigurationRepoSettings) (ConfigurationRepoSettings, error) {
	settings, err := GetConfigurationRepoSettings(database)
	if err != nil {
		return ConfigurationRepoSettings{}, err
	}
	if !settings.LegacyImported {
		if settings.URL == "" && legacy.URL != "" {
			settings = legacy
		}
		settings.LegacyImported = true
		if settings.Branch == "" {
			settings.Branch = "main"
		}
		if settings.Directory == "" {
			settings.Directory = "data/configuration-repository"
		}
		if settings.CompilerScript == "" {
			settings.CompilerScript = "scripts/Compile-Configurations.ps1"
		}
		if settings.PowerShellExecutable == "" {
			settings.PowerShellExecutable = "pwsh"
		}
		if settings.SyncIntervalMins <= 0 {
			settings.SyncIntervalMins = 60
		}
		if err := SaveConfigurationRepoSettings(database, driver, settings); err != nil {
			return ConfigurationRepoSettings{}, err
		}
	}
	if settings.Branch == "" {
		settings.Branch = "main"
	}
	if settings.Directory == "" {
		settings.Directory = "data/configuration-repository"
	}
	if settings.CompilerScript == "" {
		settings.CompilerScript = "scripts/Compile-Configurations.ps1"
	}
	if settings.PowerShellExecutable == "" {
		settings.PowerShellExecutable = "pwsh"
	}
	if settings.SyncIntervalMins <= 0 {
		settings.SyncIntervalMins = 60
	}
	return settings, nil
}

// RawConfigurationRepoPassword returns the stored repository_password exactly as
// it is in the database (ciphertext or legacy plaintext), without decrypting it.
// It is used at startup to detect whether a credential needs protection before
// any key is applied, and by the rotation subcommand.
func RawConfigurationRepoPassword(database *sql.DB) (string, error) {
	var raw string
	err := database.QueryRow(`SELECT repository_password FROM configuration_repo_settings WHERE id = 1`).Scan(&raw)
	if err != nil {
		return "", err
	}
	return raw, nil
}

// EncryptConfigurationRepoSecret ensures the repository credential is encrypted
// at rest, and fails closed when it cannot be. It runs once at startup:
//
//   - no credential stored  -> nil (nothing to protect, so no key is required);
//   - credential already encrypted and decryptable with key -> nil;
//   - credential encrypted but not decryptable with key (key mismatch, e.g. a
//     rotation that has not been applied) -> error (fatal);
//   - legacy plaintext credential and key present -> it is encrypted at rest;
//   - legacy plaintext credential and key is nil -> error (fatal): the operator
//     must configure a key before the server will start.
//
// It reads the raw column directly so it can distinguish plaintext from
// ciphertext regardless of the decrypt-on-read behaviour of
// GetConfigurationRepoSettings.
func EncryptConfigurationRepoSecret(database *sql.DB, driver string, key []byte) error {
	raw, err := RawConfigurationRepoPassword(database)
	if err != nil {
		// No row yet (table empty): nothing to protect.
		return nil
	}
	if raw == "" {
		return nil
	}
	if cryptosecret.IsEncrypted(raw) {
		if key == nil {
			return errors.New("a configuration repository credential is stored but dsc_pullserver.credential_encryption_key is not set; generate one with scripts/Generate-CredentialEncryptionKey.ps1 and set it in config.json")
		}
		if _, derr := cryptosecret.Decrypt(key, raw); derr != nil {
			return fmt.Errorf("the stored configuration repository credential cannot be decrypted with the configured key (wrong key or a pending rotation): %w", derr)
		}
		return nil
	}
	// Legacy plaintext: encrypt it with the configured key. No key -> fail closed.
	if key == nil {
		return errors.New("a configuration repository credential is stored in plaintext but dsc_pullserver.credential_encryption_key is not set; generate one with scripts/Generate-CredentialEncryptionKey.ps1 and set it in config.json")
	}
	enc, err := cryptosecret.Encrypt(key, raw)
	if err != nil {
		return err
	}
	_, err = database.Exec(`UPDATE configuration_repo_settings SET repository_password = ? WHERE id = 1`, enc)
	return err
}
