// Command go-dsc-pull is a DSC pull server for PowerShell Desired State
// Configuration (DSC) v2 and the Windows Local Configuration Manager (LCM).
//
// It implements the MS-DSCPM pull-server protocol, and adds a web console, a
// REST API, the management of the node certificates and a Git configuration
// repository. The web assets and the database schema are embedded in the binary.
// The data is stored in SQLite or SQL Server.
//
// Usage:
//
//	go-dsc-pull [--config path] [subcommand]
//
// Without a subcommand, the server starts. The subcommands are:
//
//	init-bootstrap-admin    create the initial administrator account
//	init-secret-key         create the key of the [Encrypted] secrets (Windows)
//	rotate-credential-key   encrypt the stored Git credential with a new key
//	list-saml-migratable    list the SAML accounts without a stable identity
//	migrate-saml-account    bind a SAML account to its stable identity
//	migrate                 upgrade the database (--check tests it only,
//	                        --out writes a script for a DBA)
//
// The file config.json is read next to the executable, unless --config or the
// environment variable DSC_CONFIG gives another path.
//
// The installation and the configuration are documented in
// https://github.com/openinfraops/powershell-dsc-pullserver/tree/main/doc.
package main
