package db

import (
	"database/sql"
	"strings"
	"time"
)

// SAML NameID formats (SAML 2.0 / SAML 1.1). Only a *stable* format may be used
// as the immutable federated identity; a transient/entity NameID changes on
// every login and would make the binding useless (and break login on the next
// assertion). See IsStableSAMLNameIDFormat in internal/auth.
const (
	// samlSubjectFormatClaim is the binding format recorded when the federated
	// identity is resolved from a configured, stable SAML claim
	// (user_mapping.subject) rather than the assertion Subject/NameID. It is not
	// a NameID format; it marks the binding as stable and claim-derived. It must
	// equal handlers.samlSubjectFormatClaim.
	samlSubjectFormatClaim = "urn:openinfraops:saml:subject:claim"
)

// EnsureSAMLUsersSchema adds the immutable federated-identity columns
// (saml_issuer, saml_subject), their binding format (saml_subject_format) and
// their unique index to the users table for already-created databases. CREATE
// TABLE IF NOT EXISTS does not modify existing tables, so this backfills the
// columns that SAMLLoginHandler resolves a SAML principal by. Each addition is
// idempotent: the error is ignored if the column/index already exists (SQLite
// "duplicate column name" / guarded T-SQL).
//
// Existing rows keep a NULL saml_issuer/saml_subject. After this change the SAML
// login handler no longer auto-binds such legacy rows by e-mail (that was the
// mutable-email account-takeover surface); they must be reconciled by an
// administrator-reviewed migration.
func EnsureSAMLUsersSchema(database *sql.DB, driver string) error {
	for _, stmt := range samlUsersSchemaStatements(driver) {
		if _, err := database.Exec(stmt); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
				continue
			}
			return err
		}
	}
	return nil
}

// samlUsersSchemaStatements returns the ordered, idempotent migration statements
// used to add the federated-identity columns (and their unique index) to users.
//
// Splitting the statement list out of EnsureSAMLUsersSchema exposes the
// migration invariants — column added BEFORE the index, each guarded on its own
// object, and a filtered (non-NULL) index for SQL Server — so they can be
// unit-tested without a live database. A plain UNIQUE index on SQLite allows
// multiple NULLs, so local users (both columns NULL) are not constrained.
func samlUsersSchemaStatements(driver string) []string {
	if driver == "mssql" || driver == "sqlserver" {
		return []string{
			`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'users' AND COLUMN_NAME = 'saml_issuer') ALTER TABLE users ADD saml_issuer NVARCHAR(512) NULL`,
			`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'users' AND COLUMN_NAME = 'saml_subject') ALTER TABLE users ADD saml_subject NVARCHAR(512) NULL`,
			`IF NOT EXISTS (SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'users' AND COLUMN_NAME = 'saml_subject_format') ALTER TABLE users ADD saml_subject_format NVARCHAR(128) NULL`,
			`IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'idx_users_saml_federation' AND object_id = OBJECT_ID('users')) CREATE UNIQUE INDEX idx_users_saml_federation ON users(saml_issuer, saml_subject) WHERE saml_issuer IS NOT NULL AND saml_subject IS NOT NULL`,
		}
	}

	// SQLite (default / fallback). A plain UNIQUE index allows multiple NULLs, so
	// no filtered index is needed; the ALTER swallows "duplicate column name".
	return []string{
		`ALTER TABLE users ADD COLUMN saml_issuer TEXT NULL`,
		`ALTER TABLE users ADD COLUMN saml_subject TEXT NULL`,
		`ALTER TABLE users ADD COLUMN saml_subject_format TEXT NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_saml_federation ON users(saml_issuer, saml_subject)`,
	}
}

// GetSamlUserByFederation resolves a SAML account by its immutable federated
// identity (IdP issuer + assertion Subject/NameID), never by the mutable e-mail.
// It returns the user id, whether the account is active, and the query error
// (sql.ErrNoRows when no account is bound to that federated identity).
func GetSamlUserByFederation(db *sql.DB, issuer, subject string) (int, bool, error) {
	var id int
	var isActive bool
	err := db.QueryRow("SELECT id, is_active FROM users WHERE saml_issuer = ? AND saml_subject = ?", issuer, subject).Scan(&id, &isActive)
	return id, isActive, err
}

// CreateSamlUser inserts a new SAML account bound to its immutable federated
// identity. The e-mail is stored as mutable profile data; if another account
// (local, or any source) already owns that e-mail the UNIQUE constraint makes
// the INSERT fail, which the caller treats as a deny (never open a session on a
// colliding account nor touch its role).
func CreateSamlUser(db *sql.DB, issuer, subject, subjectFormat, email, firstName, lastName, role string) (int64, error) {
	// last_logon_date is bound as a parameter (computed in Go as UTC) so nothing
	// dynamic is concatenated into the SQL, removing the SQL-injection surface.
	result, err := db.Exec("INSERT INTO users (first_name, last_name, email, password_hash, is_active, last_logon_date, source, role, saml_issuer, saml_subject, saml_subject_format) VALUES (?, ?, ?, '', 1, ?, 'saml', ?, ?, ?, ?)",
		firstName, lastName, email, time.Now().UTC().Format("2006-01-02 15:04:05"), role, issuer, subject, subjectFormat)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// UpdateSamlUserProfile refreshes the mutable profile (first/last name, e-mail,
// role) and last_logon_date of an existing SAML account, keyed by id. The e-mail
// is treated as mutable profile data here — identity remains the immutable
// federated binding. A failure (e.g. a UNIQUE e-mail collision) is returned so
// the caller can decide; identity is not affected.
func UpdateSamlUserProfile(db *sql.DB, userID interface{}, email, firstName, lastName, role string) error {
	// last_logon_date is bound as a parameter (computed in Go as UTC) so nothing
	// dynamic is concatenated into the SQL, removing the SQL-injection surface.
	_, err := db.Exec("UPDATE users SET first_name=?, last_name=?, email=?, role=?, last_logon_date=? WHERE id=?",
		firstName, lastName, email, role, time.Now().UTC().Format("2006-01-02 15:04:05"), userID)
	return err
}


