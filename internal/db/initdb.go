
package db

import (
    "os"
    "github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
    "github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
    "io/ioutil"
    "path/filepath"
    "github.com/openinfraops/powershell-dsc-pullserver/utils"
)


// InitDB initializes the database from the SQL schema (CREATE IF NOT EXISTS).
func InitDB(cfg *schema.DBConfig) {
    database, err := OpenDB(cfg)
    if err != nil {
        logs.WriteLogFile("ERROR [INITDB] Failed to open DB: " + err.Error())
        os.Exit(1)
    }
    defer database.Close()

    exeDir, err := utils.ExePath()
    if err != nil {
        logs.WriteLogFile("ERROR [INITDB] Failed to get executable path: " + err.Error())
        os.Exit(1)
    }
    var schemaFile string
    switch cfg.Driver {
    case "sqlite":
        schemaFile = "schema_sqlite.sql"
    case "mssql", "sqlserver":
        schemaFile = "schema_mssql.sql"
    default:
        schemaFile = "schema_sqlite.sql" // fallback
    }
    schemaPath := filepath.Join(filepath.Dir(exeDir), "db", schemaFile)
    schema, err := ioutil.ReadFile(schemaPath)
    if err != nil {
        logs.WriteLogFile("ERROR [INITDB] Failed to read " + schemaFile + ": " + err.Error())
        os.Exit(1)
    }

    _, err = database.Exec(string(schema))
    if err != nil {
        logs.WriteLogFile("ERROR [INITDB] Failed to execute SQL schema: " + err.Error())
        os.Exit(1)
    }

	if err := EnsureAuditSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure audit schema columns/triggers: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureSecurityNotificationsSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure security notifications schema: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureInfraSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure infra schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureAgentSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure agent schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureConfigurationRepoSettingsSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure configuration repo settings schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureDscSettingsSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure dsc_settings schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureAPITokenSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure user_api_tokens schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureSAMLUsersSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure users SAML federation schema columns: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureDriftSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure drift schema: " + err.Error())
		os.Exit(1)
	}

	if err := EnsureErrorGroupsSchema(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to ensure error_groups schema columns: " + err.Error())
		os.Exit(1)
	}

	if _, err := InitializeDscSettings(database, cfg.Driver); err != nil {
		logs.WriteLogFile("ERROR [INITDB] Failed to initialize dsc_settings: " + err.Error())
		os.Exit(1)
	}

    logs.WriteLogFile("INFO [INITDB] DB schema checked/created.")
}