package main

import (
	"fmt"
	"os"

	"github.com/openinfraops/powershell-dsc-pullserver/internal"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/cryptosecret"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// runRotateCredentialKey handles the CLI subcommand "rotate-credential-key". It
// re-encrypts the configuration-repository credential stored in the database
// with a new key:
//
//   - the NEW key is read from dsc_pullserver.credential_encryption_key in
//     config.json (set it there first; the generator script can produce it);
//   - the OLD key is supplied via -old-credential-key or the
//     DSC_CREDENTIAL_KEY_OLD environment variable (it is deliberately not put in
//     config.json, which now holds the new key).
//
// Use it to rotate the key — for example after a suspected key compromise — to
// let the application migrate the stored secret to the new key without a plain
// storage window:
//
//	.\DSC-Admin-Console.exe rotate-credential-key -old-credential-key <old>
//
// The command decrypts the stored credential with the old key and re-encrypts it
// with the new key, then exits. A subsequent normal start uses the new key. A
// legacy plaintext credential (never encrypted) is also accepted: it is simply
// encrypted with the new key.
func runRotateCredentialKey() int {
	appCfg, err := internal.LoadAppConfig("config.json")
	if err != nil {
		fmt.Printf("Error: failed to load config.json: %v\n", err)
		return 1
	}
	newKey, err := cryptosecret.DeriveKey(appCfg.DSCPullServer.CredentialEncryptionKey)
	if err != nil {
		fmt.Printf("Error: dsc_pullserver.credential_encryption_key in config.json is invalid: %v\n", err)
		return 1
	}
	oldKeyStr := flagValue("old-credential-key", os.Getenv("DSC_CREDENTIAL_KEY_OLD"))
	if oldKeyStr == "" {
		fmt.Println("Error: the old key is required. Pass it via -old-credential-key or the DSC_CREDENTIAL_KEY_OLD environment variable.")
		return 1
	}
	oldKey, err := cryptosecret.DeriveKey(oldKeyStr)
	if err != nil {
		fmt.Printf("Error: the old key is invalid: %v\n", err)
		return 1
	}
	if string(newKey) == string(oldKey) {
		fmt.Println("Error: the new key equals the old key; nothing to rotate.")
		return 1
	}

	dbCfg := &schema.DBConfig{
		Driver:                 appCfg.Database.Driver,
		Server:                 appCfg.Database.Server,
		Port:                   appCfg.Database.Port,
		User:                   appCfg.Database.User,
		Password:               appCfg.Database.Password,
		Database:               appCfg.Database.Database,
		UseEncryption:          appCfg.Database.UseEncryption,
		TrustServerCertificate: appCfg.Database.TrustServerCertificate,
	}
	dbConn, err := db.OpenDB(dbCfg)
	if err != nil {
		fmt.Printf("Error: failed to open database: %v\n", err)
		return 1
	}
	defer dbConn.Close()

	raw, err := db.RawConfigurationRepoPassword(dbConn)
	if err != nil {
		fmt.Println("No configuration repository credential found; nothing to rotate.")
		return 0
	}
	if raw == "" {
		fmt.Println("No configuration repository credential found; nothing to rotate.")
		return 0
	}
	// Decrypt with the old key. A legacy plaintext value passes through unchanged.
	plain, err := cryptosecret.Decrypt(oldKey, raw)
	if err != nil {
		fmt.Printf("Error: failed to decrypt the stored credential with the old key: %v\n", err)
		return 1
	}
	enc, err := cryptosecret.Encrypt(newKey, plain)
	if err != nil {
		fmt.Printf("Error: failed to encrypt with the new key: %v\n", err)
		return 1
	}
	if _, err := dbConn.Exec(`UPDATE configuration_repo_settings SET repository_password = ? WHERE id = 1`, enc); err != nil {
		fmt.Printf("Error: failed to persist the rotated credential: %v\n", err)
		return 1
	}
	fmt.Println("Credential encryption key rotated successfully.")
	fmt.Println("The configuration repository credential has been re-encrypted with the new key.")
	fmt.Println("A subsequent normal start of the server will use the new key from config.json.")
	return 0
}
