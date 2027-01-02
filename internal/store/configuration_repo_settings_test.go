package store

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/cryptosecret"
	_ "modernc.org/sqlite"
)

func newRepoSettingsDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`CREATE TABLE configuration_repo_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1), enabled INTEGER NOT NULL DEFAULT 0,
		repository_url TEXT NOT NULL DEFAULT '', branch TEXT NOT NULL DEFAULT 'main',
		checkout_directory TEXT NOT NULL DEFAULT 'data/configuration-repository',
		compiler_script TEXT NOT NULL DEFAULT 'scripts/Compile-Configurations.ps1',
		powershell_executable TEXT NOT NULL DEFAULT 'pwsh', repository_username TEXT NOT NULL DEFAULT '',
		repository_password TEXT NOT NULL DEFAULT '', sync_interval_mins INTEGER NOT NULL DEFAULT 60,
		compile_on_node_registration INTEGER NOT NULL DEFAULT 0, legacy_imported INTEGER NOT NULL DEFAULT 0,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO configuration_repo_settings (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	return database
}

func TestConfigurationRepoSettingsLegacyImportAndSave(t *testing.T) {
	database := newRepoSettingsDB(t)
	defer database.Close()

	legacy := ConfigurationRepoSettings{
		Enabled: true, URL: "https://example.test/configs.git", Branch: "release",
		Directory: "checkout", CompilerScript: "compile.ps1", PowerShellExecutable: "pwsh-preview",
		SyncIntervalMins: 15, CompileOnNodeRegistration: true,
	}
	settings, err := InitializeConfigurationRepoSettings(database, "sqlite", legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !settings.LegacyImported || settings.URL != legacy.URL || !settings.CompileOnNodeRegistration {
		t.Fatalf("legacy settings were not imported: %+v", settings)
	}

	settings.URL = ""
	settings.Enabled = false
	if err := SaveConfigurationRepoSettings(database, "sqlite", settings); err != nil {
		t.Fatal(err)
	}
	settings, err = InitializeConfigurationRepoSettings(database, "sqlite", legacy)
	if err != nil {
		t.Fatal(err)
	}
	if settings.URL != "" || settings.Enabled {
		t.Fatalf("cleared settings were restored from legacy config: %+v", settings)
	}
}

func TestConfigurationRepoPasswordEncryptedAtRest(t *testing.T) {
	key, _ := cryptosecret.DeriveKey("0123456789abcdef0123456789abcdef")
	SetCredentialEncryptionKey(key)
	t.Cleanup(func() { SetCredentialEncryptionKey(nil) })

	database := newRepoSettingsDB(t)
	defer database.Close()

	settings := ConfigurationRepoSettings{URL: "https://example.test/repo.git", RepositoryUsername: "user", RepositoryPassword: "ghp_supersecret"}
	if err := SaveConfigurationRepoSettings(database, "sqlite", settings); err != nil {
		t.Fatalf("Save: %v", err)
	}
	// The raw column must hold ciphertext, never the plaintext.
	raw, err := RawConfigurationRepoPassword(database)
	if err != nil {
		t.Fatalf("Raw: %v", err)
	}
	if raw == settings.RepositoryPassword {
		t.Fatal("credential was stored in plaintext")
	}
	if !cryptosecret.IsEncrypted(raw) {
		t.Fatalf("stored value is not tagged encrypted: %q", raw)
	}
	if strings.Contains(raw, "supersecret") {
		t.Fatal("plaintext leaked into the stored value")
	}
	// Reading back returns the plaintext in memory.
	got, err := GetConfigurationRepoSettings(database)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.RepositoryPassword != settings.RepositoryPassword {
		t.Fatalf("round-trip mismatch: got %q want %q", got.RepositoryPassword, settings.RepositoryPassword)
	}
}

func TestConfigurationRepoPasswordSaveFailsClosedWithoutKey(t *testing.T) {
	SetCredentialEncryptionKey(nil)
	t.Cleanup(func() { SetCredentialEncryptionKey(nil) })

	database := newRepoSettingsDB(t)
	defer database.Close()

	settings := ConfigurationRepoSettings{URL: "https://example.test/repo.git", RepositoryPassword: "secret"}
	if err := SaveConfigurationRepoSettings(database, "sqlite", settings); err == nil {
		t.Fatal("Save of a non-empty credential without a key did not fail closed")
	}
}

func TestEncryptConfigurationRepoSecretMigratesPlaintext(t *testing.T) {
	key, _ := cryptosecret.DeriveKey("0123456789abcdef0123456789abcdef")
	SetCredentialEncryptionKey(key)
	t.Cleanup(func() { SetCredentialEncryptionKey(nil) })

	database := newRepoSettingsDB(t)
	defer database.Close()
	if _, err := database.Exec(`UPDATE configuration_repo_settings SET repository_password = 'legacy-plaintext' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}

	if err := EncryptConfigurationRepoSecret(database, "sqlite", key); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	raw, _ := RawConfigurationRepoPassword(database)
	if !cryptosecret.IsEncrypted(raw) {
		t.Fatalf("credential was not migrated to ciphertext: %q", raw)
	}
	plain, err := cryptosecret.Decrypt(key, raw)
	if err != nil {
		t.Fatalf("decrypt migrated value: %v", err)
	}
	if plain != "legacy-plaintext" {
		t.Fatalf("migrated value mismatch: %q", plain)
	}
}

func TestEncryptConfigurationRepoSecretFailsClosedOnPlaintextWithoutKey(t *testing.T) {
	SetCredentialEncryptionKey(nil)
	t.Cleanup(func() { SetCredentialEncryptionKey(nil) })

	database := newRepoSettingsDB(t)
	defer database.Close()
	if _, err := database.Exec(`UPDATE configuration_repo_settings SET repository_password = 'legacy-plaintext' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if err := EncryptConfigurationRepoSecret(database, "sqlite", nil); err == nil {
		t.Fatal("startup migration of plaintext without a key did not fail closed")
	}
}

func TestEncryptConfigurationRepoSecretNoOpWhenEmpty(t *testing.T) {
	key, _ := cryptosecret.DeriveKey("0123456789abcdef0123456789abcdef")
	SetCredentialEncryptionKey(key)
	t.Cleanup(func() { SetCredentialEncryptionKey(nil) })

	database := newRepoSettingsDB(t)
	defer database.Close()
	// No credential configured: migration is a no-op even with a nil key.
	SetCredentialEncryptionKey(nil)
	if err := EncryptConfigurationRepoSecret(database, "sqlite", nil); err != nil {
		t.Fatalf("migration of empty credential should be a no-op: %v", err)
	}
}
