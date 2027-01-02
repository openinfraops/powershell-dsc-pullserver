package testutil

import (
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// SetupMSSQLMigratedDB creates a temporary SQL Server database with the full production
// schema, opened the way the server opens it, and drops it at the end of the test. It
// skips the test when MSSQL_TEST_PASSWORD is not set. MSSQL_TEST_HOST, MSSQL_TEST_PORT
// and MSSQL_TEST_USER are optional, as for the tests of the store package.
func SetupMSSQLMigratedDB(t *testing.T) *sql.DB {
	t.Helper()
	cfg := mssqlTestConfig(t)
	master := openMSSQL(t, cfg, "master")
	name := fmt.Sprintf("dsc_test_%d", time.Now().UnixNano())
	// The name is made here, from a number: it needs no escaping.
	if _, err := master.Exec("CREATE DATABASE [" + name + "]"); err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}
	t.Cleanup(func() {
		// The first statement closes the connections that are still open.
		for _, stmt := range []string{
			"ALTER DATABASE [" + name + "] SET SINGLE_USER WITH ROLLBACK IMMEDIATE",
			"DROP DATABASE [" + name + "]",
		} {
			if _, err := master.Exec(stmt); err != nil {
				t.Logf("drop database %s: %v", name, err)
			}
		}
	})
	database := openMSSQL(t, cfg, name)
	if err := store.Migrate(database, "mssql"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return database
}

// SetupMSSQLReregServerDB is SetupReregServerDB on SQL Server: the same settings and the
// same app config. It skips the test when MSSQL_TEST_PASSWORD is not set.
func SetupMSSQLReregServerDB(t *testing.T) *sql.DB {
	t.Helper()
	database := SetupMSSQLMigratedDB(t)
	injectReregServer(t, database, "mssql")
	return database
}

// mssqlTestConfig reads the connection to the test server from the environment. The
// server of the CI has no certificate, so the connection is not encrypted.
func mssqlTestConfig(t *testing.T) config.DBConfig {
	t.Helper()
	password := os.Getenv("MSSQL_TEST_PASSWORD")
	if password == "" {
		t.Skip("MSSQL_TEST_PASSWORD not set; skipping the test on SQL Server")
	}
	port, err := strconv.Atoi(envOrDefault("MSSQL_TEST_PORT", "1433"))
	if err != nil {
		t.Fatalf("MSSQL_TEST_PORT: %v", err)
	}
	return config.DBConfig{
		Driver:                 "mssql",
		Server:                 envOrDefault("MSSQL_TEST_HOST", "localhost"),
		Port:                   port,
		User:                   envOrDefault("MSSQL_TEST_USER", "sa"),
		Password:               password,
		UseEncryption:          config.Ptr(false),
		TrustServerCertificate: true,
	}
}

func envOrDefault(key, value string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return value
}

// openMSSQL opens a database and waits until it answers: a server that has just started,
// or a database that was just created, can refuse the first connections.
func openMSSQL(t *testing.T, cfg config.DBConfig, name string) *sql.DB {
	t.Helper()
	cfg.Database = name
	database, err := store.OpenDB(&cfg)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	t.Cleanup(func() { database.Close() })
	deadline := time.Now().Add(60 * time.Second)
	for {
		err := database.Ping()
		if err == nil {
			return database
		}
		if time.Now().After(deadline) {
			t.Fatalf("SQL Server does not answer for %s: %v", name, err)
		}
		time.Sleep(time.Second)
	}
}
