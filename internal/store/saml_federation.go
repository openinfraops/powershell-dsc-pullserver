package store

import (
	"database/sql"
	"strings"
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
	// samlSubjectFormatEntity / samlSubjectFormatTransient are NameID formats
	// whose subject value is re-issued on every login, so a binding made with
	// them cannot act as an immutable identity. They identify accounts that are
	// eligible for an explicit migration (see IsMigrationEligibleSAMLBinding).
	samlSubjectFormatEntity    = "urn:oasis:names:tc:saml:2.0:nameid-format:entity"
	samlSubjectFormatTransient = "urn:oasis:names:tc:saml:2.0:nameid-format:transient"
)

// IsMigrationEligibleSAMLBinding reports whether a stored federated binding is
// NOT a reliable immutable identity, so the account is eligible for the explicit
// administrator-reviewed migration. An account that is already bound to a stable
// identity is never eligible (it resolves normally and must not be re-bound, or
// the mutable-email account-takeover would re-open). Empty/unknown format
// (legacy rows) and the transient/entity formats are eligible.
func IsMigrationEligibleSAMLBinding(format string) bool {
	f := strings.TrimSpace(strings.ToLower(format))
	if f == "" {
		return true // legacy row: format unknown
	}
	return f == samlSubjectFormatTransient || f == samlSubjectFormatEntity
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
	return InsertReturningID(db, "INSERT INTO users (first_name, last_name, email, password_hash, is_active, last_logon_date, source, role, saml_issuer, saml_subject, saml_subject_format) VALUES (?, ?, ?, '', 1, ?, 'saml', ?, ?, ?, ?)",
		firstName, lastName, email, NowValue(currentDriver()), role, issuer, subject, subjectFormat)
}

// MigratableSamlAccount describes a SAML account that is eligible for the
// explicit, administrator-reviewed federated-identity migration: it has no
// reliable immutable binding yet (unbound, or bound to a transient/entity NameID
// re-issued on every login). Such an account cannot be resolved by
// GetSamlUserByFederation, and (per the mutable-email account-takeover fix) the
// login handler must NOT bind it by e-mail. An administrator promotes it using a
// verified stable subject.
type MigratableSamlAccount struct {
	ID             int64
	Email          string
	CurrentSubject string
	CurrentFormat  string
	PendingSubject string
	PendingFormat  string
}

// ListMigratableSamlAccounts returns the SAML accounts that are eligible for the
// explicit migration (source='saml' AND not bound to a stable identity), so an
// administrator can review them before promoting a verified subject.
func ListMigratableSamlAccounts(db *sql.DB) ([]MigratableSamlAccount, error) {
	rows, err := db.Query(`
		SELECT id, email, COALESCE(saml_subject,''), COALESCE(saml_subject_format,''),
		       COALESCE(saml_subject_pending,''), COALESCE(saml_subject_pending_format,'')
		FROM users
		WHERE source = 'saml'
		  AND (saml_subject IS NULL OR saml_subject = ''
		       OR saml_subject_format IS NULL
		       OR LOWER(saml_subject_format) IN (?, ?))
		ORDER BY id`,
		samlSubjectFormatTransient, samlSubjectFormatEntity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MigratableSamlAccount
	for rows.Next() {
		var a MigratableSamlAccount
		if err := rows.Scan(&a.ID, &a.Email, &a.CurrentSubject, &a.CurrentFormat,
			&a.PendingSubject, &a.PendingFormat); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountMutableSAMLNameIDUsers returns the number of SAML accounts currently bound
// with a mutable NameID format (emailAddress, unspecified or empty/NULL subject
// format). SEC4/F15 uses it to require an explicit confirmation before the
// operator turns saml_allow_mutable_nameid off, so the impact is visible. A
// persistent binding (or a user_mapping.subject claim) is never counted.
func CountMutableSAMLNameIDUsers(db *sql.DB) (int, error) {
	var n int
	err := db.QueryRow(`
		SELECT COUNT(*) FROM users
		WHERE source = 'saml'
		  AND saml_subject IS NOT NULL
		  AND (saml_subject_format IS NULL
		       OR saml_subject_format = ''
		       OR LOWER(saml_subject_format) IN (?, ?, ?, ?))`,
		"urn:oasis:names:tc:saml:1.1:nameid-format:emailaddress",
		"urn:oasis:names:tc:saml:1.1:nameid-format:unspecified",
		"urn:oasis:names:tc:saml:2.0:nameid-format:emailaddress",
		"urn:oasis:names:tc:saml:2.0:nameid-format:unspecified",
	).Scan(&n)
	return n, err
}

// GetMigratableSamlAccountByEmail returns a migration-eligible SAML account
// whose e-mail matches, or sql.ErrNoRows when none (or when the account is local
// or already bound to a stable identity).
func GetMigratableSamlAccountByEmail(db *sql.DB, email string) (MigratableSamlAccount, error) {
	var a MigratableSamlAccount
	// The predicate is a literal column with a bound value; no SQL is built by
	// concatenation, so the query string is constant and only values are bound.
	err := db.QueryRow(`SELECT id, email, COALESCE(saml_subject,''), COALESCE(saml_subject_format,''),
		       COALESCE(saml_subject_pending,''), COALESCE(saml_subject_pending_format,'')
		FROM users
		WHERE source = 'saml' AND email = ?
		  AND (saml_subject IS NULL OR saml_subject = ''
		       OR saml_subject_format IS NULL
		       OR LOWER(saml_subject_format) IN (?, ?))`,
		email, samlSubjectFormatTransient, samlSubjectFormatEntity).Scan(
		&a.ID, &a.Email, &a.CurrentSubject, &a.CurrentFormat, &a.PendingSubject, &a.PendingFormat)
	return a, err
}

// GetMigratableSamlAccountByID returns a migration-eligible SAML account by id,
// or sql.ErrNoRows when none (or when the account is local or already bound).
func GetMigratableSamlAccountByID(db *sql.DB, id int64) (MigratableSamlAccount, error) {
	var a MigratableSamlAccount
	// The predicate is a literal column with a bound value; no SQL is built by
	// concatenation, so the query string is constant and only values are bound.
	err := db.QueryRow(`SELECT id, email, COALESCE(saml_subject,''), COALESCE(saml_subject_format,''),
		       COALESCE(saml_subject_pending,''), COALESCE(saml_subject_pending_format,'')
		FROM users
		WHERE source = 'saml' AND id = ?
		  AND (saml_subject IS NULL OR saml_subject = ''
		       OR saml_subject_format IS NULL
		       OR LOWER(saml_subject_format) IN (?, ?))`,
		id, samlSubjectFormatTransient, samlSubjectFormatEntity).Scan(
		&a.ID, &a.Email, &a.CurrentSubject, &a.CurrentFormat, &a.PendingSubject, &a.PendingFormat)
	return a, err
}

// GetLegacySamlUserByEmail returns the id of a migration-eligible SAML account
// whose e-mail matches. It is scoped to source='saml' and to accounts NOT bound
// to a stable identity, so it can never match a local account nor an account
// already reliably bound (which would re-open the mutable-email binding). It is
// used only to record a pending subject; it is never used to authorize a login.
func GetLegacySamlUserByEmail(db *sql.DB, email string) (int, error) {
	var id int
	err := db.QueryRow(`SELECT id FROM users
		WHERE email = ? AND source = 'saml'
		  AND (saml_subject IS NULL OR saml_subject = ''
		       OR saml_subject_format IS NULL
		       OR LOWER(saml_subject_format) IN (?, ?))`,
		email, samlSubjectFormatTransient, samlSubjectFormatEntity).Scan(&id)
	return id, err
}

// CaptureSamlPendingSubject records the stable federated subject seen during a
// login attempt into the non-authoritative pending columns. It never changes the
// authoritative binding; it only consolidates the data so an administrator can
// promote the correct subject without looking it up. The caller decides whether
// to authorize the login (it must not, for a legacy account).
func CaptureSamlPendingSubject(db *sql.DB, id int, subject, subjectFormat string) error {
	_, err := db.Exec(`UPDATE users SET saml_subject_pending = ?, saml_subject_pending_format = ? WHERE id = ?`,
		subject, subjectFormat, id)
	return err
}

// PromoteSamlBinding seals the explicit migration: it attaches the verified
// immutable federated identity (issuer + stable subject) to an existing SAML
// account that is still migration-eligible, and clears the pending value. The
// WHERE clause bounds it to source='saml' AND an account whose binding is not
// (yet) stable, so a local account or an account already reliably bound can
// never be overwritten. Returns sql.ErrNoRows when the account is not eligible
// (already bound to a stable identity / not a SAML account / not found).
func PromoteSamlBinding(db *sql.DB, id int64, issuer, subject, subjectFormat string) error {
	res, err := db.Exec(`UPDATE users
		SET saml_issuer = ?, saml_subject = ?, saml_subject_format = ?,
		    saml_subject_pending = NULL, saml_subject_pending_format = NULL
		WHERE id = ?
		  AND source = 'saml'
		  AND (saml_subject IS NULL OR saml_subject = ''
		       OR saml_subject_format IS NULL
		       OR LOWER(saml_subject_format) IN (?, ?))`,
		issuer, subject, subjectFormat, id, samlSubjectFormatTransient, samlSubjectFormatEntity)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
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
		firstName, lastName, email, role, NowValue(currentDriver()), userID)
	return err
}
