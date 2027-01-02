package main

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"math/big"
	"os"
	"path/filepath"

	"github.com/mattn/go-isatty"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"golang.org/x/crypto/bcrypt"
)

const (
	bootstrapAdminEmail       = "admin@localhost"
	bootstrapAdminPasswordLen = 30
)

// bootstrapAdminAlphabet is the alphabet used to generate the random password
// of the initial admin account. It excludes ambiguous characters (I, O, l, 0,
// 1) and characters that cause copy/paste problems (quotes, backslash,
// semicolon, angle brackets).
const bootstrapAdminAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+"

// randomPassword generates a cryptographically secure random password of the
// requested length, using crypto/rand (not math/rand).
func randomPassword(length int) (string, error) {
	if length <= 0 {
		return "", fmt.Errorf("length must be > 0")
	}
	max := big.NewInt(int64(len(bootstrapAdminAlphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = bootstrapAdminAlphabet[n.Int64()]
	}
	return string(out), nil
}

// bootstrapPassword generates a password that meets the strictest policy an administrator
// can choose.
func bootstrapPassword() (string, error) {
	strictest := store.PasswordPolicy{MinLength: store.HighestPasswordMinLength, RequireUpper: true, RequireLower: true, RequireDigit: true, RequireSpecial: true, RefusePersonal: true}
	for {
		password, err := randomPassword(bootstrapAdminPasswordLen)
		if err != nil || len(strictest.Check(password, "Admin", "User", bootstrapAdminEmail)) == 0 {
			return password, err
		}
	}
}

// insertBootstrapAdmin returns whether the administrator must choose another password at the
// first sign-in, as the settings say.
func insertBootstrapAdmin(database *sql.DB, driver, hash string) (mustChange bool, err error) {
	settings, err := store.ReadAuthenticationSettings(database)
	if err != nil {
		return false, err
	}
	mustChange = settings.ChangeAtFirstSignIn
	_, err = database.Exec(
		"INSERT INTO users (first_name, last_name, email, password_hash, is_active, role, source, password_changed_at, must_change_password) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		"Admin", "User", bootstrapAdminEmail, hash, true, "admin", "local", store.NowValue(driver), mustChange)
	return mustChange, err
}

// runInitBootstrapAdmin creates the initial administrator account with a random
// password, then displays it once on stdout. To run locally, once, before the
// first server startup.
//
// This mode replaces the old default account "admin@localhost / password"
// (vulnerability C1): no predictable admin identity is created automatically at
// server startup.
func runInitBootstrapAdmin() int {
	// Security: this mode displays the generated password in clear text (only
	// once). It refuses to run if stdout is not a terminal, to avoid the secret
	// being written to a redirected file ( > out.txt ) or to a CI/artifact log,
	// where it would remain in clear text.
	if !isatty.IsTerminal(os.Stdout.Fd()) {
		fmt.Fprintln(os.Stderr, "Error: init-bootstrap-admin must be run interactively (stdout must be a terminal). Refusing to print the initial admin password to a redirected/CI output.")
		return 1
	}

	appCfg, err := config.LoadAppConfig("config.json")
	if err != nil {
		fmt.Printf("Error: failed to load config.json: %v\n", err)
		return 1
	}

	dbCfg := &config.DBConfig{
		Driver:                 appCfg.Database.Driver,
		Server:                 appCfg.Database.Server,
		Port:                   appCfg.Database.Port,
		User:                   appCfg.Database.User,
		Password:               appCfg.Database.Password,
		Database:               appCfg.Database.Database,
		UseEncryption:          appCfg.Database.UseEncryption,
		TrustServerCertificate: appCfg.Database.TrustServerCertificate,
	}
	if dbCfg.Driver == "sqlite" && !filepath.IsAbs(dbCfg.Database) {
		exePath, err := utils.ExePath()
		if err == nil {
			dbCfg.Database = filepath.Join(filepath.Dir(exePath), dbCfg.Database)
		}
	}

	store.InitDB(dbCfg)
	database, err := store.OpenDB(dbCfg)
	if err != nil {
		fmt.Printf("Error: failed to open the database: %v\n", err)
		return 1
	}
	defer database.Close()

	// Refuses to create an admin if a user already exists: we must not be able to
	// reset / overwrite an existing account by rerunning the command.
	var count int
	if err := database.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		fmt.Printf("Error: failed to read users: %v\n", err)
		return 1
	}
	if count > 0 {
		fmt.Println("A user already exists: bootstrap admin creation refused.")
		fmt.Println("Log in with an existing account, or empty the users table before rerunning init-bootstrap-admin.")
		return 1
	}

	password, err := bootstrapPassword()
	if err != nil {
		fmt.Printf("Error: failed to generate password: %v\n", err)
		return 1
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		fmt.Printf("Error: failed to hash the password: %v\n", err)
		return 1
	}

	mustChange, err := insertBootstrapAdmin(database, dbCfg.Driver, string(hash))
	if err != nil {
		fmt.Printf("Error: failed to create the administrator: %v\n", err)
		return 1
	}

	fmt.Println("=============================================================")
	fmt.Println("Initial admin account created successfully.")
	fmt.Printf("  Email    : %s\n", bootstrapAdminEmail)
	// codeql[go/clear-text-logging] Deliberately displays, only once, the
	// randomly generated initial password. It is stored in the database as a
	// bcrypt hash (never in clear text); this display is the only way for the
	// operator to recover the first-login credential. It is not an application
	// log sink: the command refuses to run outside a terminal (isatty guard
	// above). See doc/dscpull/security.md.
	fmt.Printf("  Password : %s\n", password)
	fmt.Println("  (Password generated randomly, displayed only once.)")
	if mustChange {
		fmt.Println("The console asks for a new password at the first sign-in.")
	} else {
		fmt.Println("Keep it in a safe place and change it after the first login.")
	}
	fmt.Println("=============================================================")
	return 0
}
