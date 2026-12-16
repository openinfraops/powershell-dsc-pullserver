package main

import (
	"database/sql"
	"fmt"

	"github.com/openinfraops/powershell-dsc-pullserver/internal"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// samlSubjectFormatClaim is the binding format recorded when the federated
// identity is resolved from a configured, stable SAML claim (user_mapping.subject)
// rather than the assertion Subject/NameID. It matches the value used by the
// login handler and the db layer.
const samlSubjectFormatClaim = "urn:openinfraops:saml:subject:claim"

// runListSamlMigratable prints the SAML accounts that are eligible for the
// explicit federated-identity migration (source='saml' and NOT yet bound to a
// stable identity), so an administrator can review them before promoting a
// verified subject. It is read-only and never authorizes a login.
func runListSamlMigratable() int {
	appCfg, err := internal.LoadAppConfig("config.json")
	if err != nil {
		fmt.Printf("Error: failed to load config.json: %v\n", err)
		return 1
	}
	dbConn, err := openCLIAppDB(appCfg)
	if err != nil {
		fmt.Printf("Error: failed to open database: %v\n", err)
		return 1
	}
	defer dbConn.Close()

	accounts, err := db.ListMigratableSamlAccounts(dbConn)
	if err != nil {
		fmt.Printf("Error: failed to list migratable SAML accounts: %v\n", err)
		return 1
	}
	if len(accounts) == 0 {
		fmt.Println("No SAML account is pending an explicit migration.")
		return 0
	}
	fmt.Printf("%d SAML account(s) are pending an explicit migration:\n\n", len(accounts))
	fmt.Printf("%-6s %-34s %-18s %-20s %-16s\n", "ID", "EMAIL", "CURRENT_SUBJECT", "PENDING_SUBJECT", "PENDING_FMT")
	fmt.Printf("%-6s %-34s %-18s %-20s %-16s\n", "--", "-----", "---------------", "--------------", "-----------")
	for _, a := range accounts {
		curSub := a.CurrentSubject
		if curSub == "" {
			curSub = "(unbound)"
		}
		pendSub := a.PendingSubject
		if pendSub == "" {
			pendSub = "(none)"
		}
		pendFmt := a.PendingFormat
		if pendFmt == "" {
			pendFmt = "(none)"
		}
		fmt.Printf("%-6d %-34s %-18s %-20s %-16s\n", a.ID, a.Email, curSub, pendSub, pendFmt)
	}
	fmt.Println("\nPromote the verified subject for one account with:")
	fmt.Println("  .\\DSC-Admin-Console.exe migrate-saml-account --email <email> [--subject <stable-subject>] [--issuer <idp-entity-id>]")
	return 0
}

// runMigrateSamlAccount seals the explicit migration for ONE SAML account by
// attaching a verified immutable federated identity (IdP issuer + stable
// subject). It only ever promotes an account that is NOT yet bound to a stable
// identity, so a local account or an already-bound account can never be
// overwritten (sql.ErrNoRows -> refusal). The subject is taken from --subject or
// from the value captured automatically at login (saml_subject_pending). The
// issuer defaults to the value the running server resolves from the IdP metadata
// when SAML is enabled; otherwise --issuer is required.
func runMigrateSamlAccount() int {
	appCfg, err := internal.LoadAppConfig("config.json")
	if err != nil {
		fmt.Printf("Error: failed to load config.json: %v\n", err)
		return 1
	}
	dbConn, err := openCLIAppDB(appCfg)
	if err != nil {
		fmt.Printf("Error: failed to open database: %v\n", err)
		return 1
	}
	defer dbConn.Close()

	email := flagValue("email", "")
	idStr := flagValue("id", "")
	if email == "" && idStr == "" {
		fmt.Println("Error: pass --email <email> or --id <user id> to identify the account to migrate.")
		return 1
	}

	// Load the migration-eligible account (fail closed if local / already bound).
	var account db.MigratableSamlAccount
	if email != "" {
		account, err = db.GetMigratableSamlAccountByEmail(dbConn, email)
	} else {
		var id int64
		if _, perr := fmt.Sscanf(idStr, "%d", &id); perr != nil || id <= 0 {
			fmt.Printf("Error: invalid --id %q.\n", idStr)
			return 1
		}
		account, err = db.GetMigratableSamlAccountByID(dbConn, id)
	}
	if err == sql.ErrNoRows {
		fmt.Println("Refusing to migrate: this account is NOT a SAML account pending migration (it may be a local account or already bound to a stable identity).")
		return 1
	}
	if err != nil {
		fmt.Printf("Error: failed to load the account: %v\n", err)
		return 1
	}

	// Resolve the stable subject: explicit --subject, else the captured pending.
	subject := flagValue("subject", account.PendingSubject)
	if subject == "" {
		fmt.Println("Error: no subject to migrate with. Pass --subject <stable-subject> (the IdP's stable identifier, e.g. objectidentifier) or let the user log in once so the subject is captured automatically.")
		return 1
	}
	subjectFormat := flagValue("subject-format", account.PendingFormat)
	if subjectFormat == "" {
		subjectFormat = samlSubjectFormatClaim
	}

	// Resolve the IdP issuer: explicit --issuer, else the value the server
	// resolves from the IdP metadata when SAML is enabled.
	issuer := flagValue("issuer", "")
	if issuer == "" {
		if appCfg.SAML.Enabled {
			_, derived, bErr := auth.BuildSamlMiddleware(appCfg)
			if bErr != nil {
				fmt.Printf("Error: could not resolve the IdP issuer from the SAML metadata (%v). Pass --issuer <idp-entity-id> explicitly.\n", bErr)
				return 1
			}
			issuer = derived
		}
	}
	if issuer == "" {
		fmt.Println("Error: the IdP issuer is required. Pass --issuer <idp-entity-id> (the IdP entity ID the server resolves from its metadata).")
		return 1
	}

	// Promote (fail closed: only applies to a still migration-eligible account).
	if err := db.PromoteSamlBinding(dbConn, account.ID, issuer, subject, subjectFormat); err != nil {
		if err == sql.ErrNoRows {
			fmt.Println("Refusing to migrate: the account changed state (already bound to a stable identity or no longer a SAML account). Nothing was modified.")
			return 1
		}
		fmt.Printf("Error: failed to promote the federated identity: %v\n", err)
		return 1
	}

	// Audit the administrator-reviewed migration action.
	_ = db.InsertAudit(dbConn, appCfg.Database.Driver, account.Email, "saml.migration.promoted", "user",
		"Admin promoted SAML account to immutable federated identity (issuer: "+issuer+")", "admin-cli")

	fmt.Printf("Migrated SAML account %s (id=%d): bound to issuer=%q subject=%q (format=%q).\n",
		account.Email, account.ID, issuer, subject, subjectFormat)
	fmt.Println("The user can now log in via SAML; the account resolves by (saml_issuer, saml_subject).")
	return 0
}

// openCLIAppDB opens the application database using the config, resolving a
// relative SQLite path next to the executable (as the server does).
func openCLIAppDB(appCfg *schema.AppConfig) (*sql.DB, error) {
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
	db.InitDB(dbCfg)
	return db.OpenDB(dbCfg)
}
