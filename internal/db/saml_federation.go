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
	samlSubjectFormatClaim    = "urn:openinfraops:saml:subject:claim"
	samlSubjectFormatEntity   = "urn:oasis:names:tc:saml:2.0:nameid-format:entity"
	samlSubjectFormatTransient = "urn:oasis:names:tc:saml:2.0:nameid-format:transient"
)

// IsUnstableSAMLBindingFormat reports whether a stored federated binding format
// is one whose subject value cannot be relied on as an immutable identity: a
// transient/entity NameID (re-issued on every login) or an unknown/legacy value
// (NULL, recorded before the format was stored). Only such accounts may be
// re-bound by e-mail during the one-time migration, so an account that is
// already bound to a *stable* identity can never be hijacked by e-mail.
func IsUnstableSAMLBindingFormat(format string) bool {
	format = strings.TrimSpace(strings.ToLower(format))
	if format == "" {
		return true // legacy row: format unknown
	}
	return format == samlSubjectFormatTransient || format == samlSubjectFormatEntity
}

// EnsureSAMLUsersSchema adds the immutable federated-identity columns
// (saml_issuer, saml_subject), their binding format (saml_subject_format) and
// their unique index to the users table for already-created databases. CREATE
// TABLE IF NOT EXISTS does not modify existing tables, so this backfills the
// columns that SAMLLoginHandler resolves a SAML principal by. Each addition is
// idempotent: the error is ignored if the column/index already exists (SQLite
// "duplicate column name" / guarded T-SQL).
//
// Existing rows keep a NULL saml_issuer/saml_subject until their first SAML
// login after upgrade, at which point the handler binds the federated identity
// to the legacy SAML account (see GetBindinglessSamlUserByEmail).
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

// GetBindinglessSamlUserByEmail returns the id of a legacy SAML account whose
// e-mail matches but which has no federated identity bound yet (saml_subject is
// NULL/empty). It is the one-time bridge used after upgrade to attach the
// immutable federated identity to an existing SAML account. It is scoped to
// source='saml' and to unbound rows, so it can never match a local account nor
// an already-bound account (which would re-open the mutable e-mail binding).
func GetBindinglessSamlUserByEmail(db *sql.DB, email string) (int, error) {
	var id int
	err := db.QueryRow("SELECT id FROM users WHERE email = ? AND source = 'saml' AND (saml_subject IS NULL OR saml_subject = '')", email).Scan(&id)
	return id, err
}

// GetUnstableSamlUserByEmail returns the id of an existing SAML account whose
// e-mail matches but whose federated binding is *unstable* (a transient/entity
// NameID re-issued on every login, or an unknown/legacy format). Such a binding
// cannot act as an identity, so the account can safely be re-bound to the now
// stable federated identity without opening a properly-bound account to an
// e-mail-takeover. It never matches a local account nor an account bound to a
// stable format.
func GetUnstableSamlUserByEmail(db *sql.DB, email string) (int, error) {
	var id int
	var format sql.NullString
	err := db.QueryRow(`SELECT id, saml_subject_format FROM users WHERE email = ? AND source = 'saml' AND saml_subject IS NOT NULL AND saml_subject != ''`, email).Scan(&id, &format)
	if err != nil {
		return 0, err
	}
	if !IsUnstableSAMLBindingFormat(format.String) {
		return 0, sql.ErrNoRows
	}
	return id, nil
}

// CreateSamlUser inserts a new SAML account bound to its immutable federated
// identity. The e-mail is stored as mutable profile data; if another account
// (local, or any source) already owns that e-mail the UNIQUE constraint makes
// the INSERT fail, which the caller treats as a deny (never open a session on a
// colliding account nor touch its role).
func CreateSamlUser(db *sql.DB, driver, issuer, subject, subjectFormat, email, firstName, lastName, role string) (int64, error) {
	var result sql.Result
	var err error
	if driver == "mssql" || driver == "sqlserver" {
		result, err = db.Exec("INSERT INTO users (first_name, last_name, email, password_hash, is_active, last_logon_date, source, role, saml_issuer, saml_subject, saml_subject_format) VALUES (?, ?, ?, '', 1, "+NowExpr(driver)+", 'saml', ?, ?, ?, ?)",
			firstName, lastName, email, role, issuer, subject, subjectFormat)
	} else {
		result, err = db.Exec("INSERT INTO users (first_name, last_name, email, password_hash, is_active, last_logon_date, source, role, saml_issuer, saml_subject, saml_subject_format) VALUES (?, ?, ?, '', 1, ?, 'saml', ?, ?, ?, ?)",
			firstName, lastName, email, time.Now().Format("2006-01-02 15:04:05"), role, issuer, subject, subjectFormat)
	}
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
func UpdateSamlUserProfile(db *sql.DB, driver string, userID interface{}, email, firstName, lastName, role string) error {
	var err error
	if driver == "mssql" || driver == "sqlserver" {
		_, err = db.Exec("UPDATE users SET first_name=?, last_name=?, email=?, role=?, last_logon_date="+NowExpr(driver)+" WHERE id=?",
			firstName, lastName, email, role, userID)
	} else {
		_, err = db.Exec("UPDATE users SET first_name=?, last_name=?, email=?, role=?, last_logon_date=? WHERE id=?",
			firstName, lastName, email, role, time.Now().Format("2006-01-02 15:04:05"), userID)
	}
	return err
}

// BindSamlUserFederation attaches the immutable federated identity to a legacy
// SAML account (one-time migration) and refreshes its mutable profile and
// last_logon_date. After this call the account is resolved purely by
// saml_issuer/saml_subject.
func BindSamlUserFederation(db *sql.DB, driver string, userID interface{}, issuer, subject, subjectFormat, email, firstName, lastName, role string) error {
	var err error
	if driver == "mssql" || driver == "sqlserver" {
		_, err = db.Exec("UPDATE users SET first_name=?, last_name=?, email=?, role=?, saml_issuer=?, saml_subject=?, saml_subject_format=?, last_logon_date="+NowExpr(driver)+" WHERE id=? AND (saml_subject IS NULL OR saml_subject = '')",
			firstName, lastName, email, role, issuer, subject, subjectFormat, userID)
	} else {
		_, err = db.Exec("UPDATE users SET first_name=?, last_name=?, email=?, role=?, saml_issuer=?, saml_subject=?, saml_subject_format=?, last_logon_date=? WHERE id=? AND (saml_subject IS NULL OR saml_subject = '')",
			firstName, lastName, email, role, issuer, subject, subjectFormat, time.Now().Format("2006-01-02 15:04:05"), userID)
	}
	return err
}

// RebindUnstableSamlUser re-binds a SAML account whose existing federated
// binding is unstable (a transient/entity NameID, or a legacy row with an
// unknown format) to the now stable federated identity, identified by e-mail.
// It only updates a source='saml' row whose binding format is unstable, so a
// local account and an account already bound to a stable identity can never be
// hijacked by e-mail. Returns the re-bound user id, or sql.ErrNoRows when no
// eligible account matches.
func RebindUnstableSamlUser(db *sql.DB, driver string, email, issuer, subject, subjectFormat, firstName, lastName, role string) (int64, error) {
	id, err := GetUnstableSamlUserByEmail(db, email)
	if err != nil {
		return 0, err
	}
	var bindErr error
	if driver == "mssql" || driver == "sqlserver" {
		_, bindErr = db.Exec("UPDATE users SET first_name=?, last_name=?, email=?, role=?, saml_issuer=?, saml_subject=?, saml_subject_format=?, last_logon_date="+NowExpr(driver)+" WHERE id=? AND (saml_subject_format IS NULL OR LOWER(saml_subject_format) IN ('"+samlSubjectFormatTransient+"','"+samlSubjectFormatEntity+"'))",
			firstName, lastName, email, role, issuer, subject, subjectFormat, id)
	} else {
		_, bindErr = db.Exec("UPDATE users SET first_name=?, last_name=?, email=?, role=?, saml_issuer=?, saml_subject=?, saml_subject_format=?, last_logon_date=? WHERE id=? AND (saml_subject_format IS NULL OR LOWER(saml_subject_format) IN ('"+samlSubjectFormatTransient+"','"+samlSubjectFormatEntity+"'))",
			firstName, lastName, email, role, issuer, subject, subjectFormat, time.Now().Format("2006-01-02 15:04:05"), id)
	}
	if bindErr != nil {
		return 0, bindErr
	}
	return int64(id), nil
}
