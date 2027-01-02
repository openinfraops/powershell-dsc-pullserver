package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// The lifetime of the API tokens (#75).

func TestAPITokenLifetime(t *testing.T) {
	checkTokenMigration(t, openTestSQLite(t), "sqlite")
	checkTokenLifetime(t, openMigratedSQLite(t), "sqlite")
}

func TestMSSQL_APITokenLifetime(t *testing.T) {
	host, port, user, pass := mssqlTestConfig(t)
	prev := config.Current
	config.Current = &config.AppConfig{Database: config.DBConfig{Driver: "mssql"}}
	t.Cleanup(func() { config.Current = prev })
	checkTokenMigration(t, openMssqlTestDB(t, user, pass, host, port), "mssql")
	checkTokenLifetime(t, mssqlFreshTestDB(t, user, pass, host, port), "mssql")
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// An old token must work right after the update, with a lifetime that starts there.
func checkTokenMigration(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	all, err := loadMigrations(driver)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureMigrationsTable(db, driver); err != nil {
		t.Fatal(err)
	}
	if err := migrateSet(db, driver, all[:14]); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES ('a', 'b', 'old@example.test', 'x', 'admin', 1)`)
	mustExec(t, db, `INSERT INTO user_api_tokens (user_id, token_sha256, label, is_active, created_at) SELECT id, ?, 'old', 1, ? FROM users WHERE email = 'old@example.test'`,
		sha256Hex("old-token"), timeValue(driver, time.Now().AddDate(-3, 0, 0)))
	if err := Migrate(db, driver); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckAPIToken(db, "old-token"); err != nil {
		t.Errorf("the old token after the update: %v", err)
	}
	tokens, err := ListOpenAPITokens(db)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("tokens = %+v, %v", tokens, err)
	}
	if d := time.Until(tokens[0].ExpiresAt) - 365*24*time.Hour; d > time.Minute || d < -5*time.Minute {
		t.Errorf("the old token ends on %s, want 365 days after the update", tokens[0].ExpiresAt)
	}
}

func checkTokenLifetime(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	uid, err := InsertReturningID(db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)`, "a", "b", "svc@example.test", "x", "admin", true)
	if err != nil {
		t.Fatal(err)
	}
	off, err := InsertReturningID(db, `INSERT INTO users (first_name, last_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)`, "c", "d", "off@example.test", "x", "user", false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	add := func(owner int64, label string, left time.Duration) {
		t.Helper()
		if err := StoreAPIToken(db, owner, label, label, now.Add(left)); err != nil {
			t.Fatal(err)
		}
	}
	const day = 24 * time.Hour
	add(uid, "far", 200*day)
	add(uid, "month", 29*day+time.Hour)
	add(uid, "week", 6*day+time.Hour)
	add(uid, "past", -time.Hour)
	add(uid, "forgotten", -50*day)
	add(uid, "replaced in time", -2*time.Hour)
	mustExec(t, db, `UPDATE user_api_tokens SET last_used_at = ? WHERE label = 'replaced in time'`, timeValue(driver, now.Add(-3*time.Hour)))
	add(uid, "revoked", 2*day)
	mustExec(t, db, `UPDATE user_api_tokens SET is_active = 0, revoked_at = ? WHERE label = 'revoked'`, NowValue(driver))
	add(off, "disabled", 3*day)
	mustExec(t, db, `INSERT INTO user_api_tokens (user_id, token_sha256, label, is_active, created_at) VALUES (?, ?, 'no end', 1, ?)`, uid, sha256Hex("no end"), NowValue(driver))

	// Created long ago, so with the delays of 30 and 7 days.
	mustExec(t, db, `UPDATE user_api_tokens SET created_at = ?`, timeValue(driver, now.Add(-165*day)))
	for _, label := range []string{"far", "month", "week"} {
		if id, err := CheckAPIToken(db, label); err != nil || id != uid {
			t.Errorf("%s: %d, %v", label, id, err)
		}
	}
	for _, label := range []string{"past", "no end"} {
		if _, err := CheckAPIToken(db, label); !errors.Is(err, ErrAPITokenExpired) {
			t.Errorf("%s: %v, want ErrAPITokenExpired", label, err)
		}
	}
	if _, err := CheckAPIToken(db, "revoked"); err == nil || errors.Is(err, ErrAPITokenExpired) {
		t.Errorf("revoked: %v, want an invalid token", err)
	}

	tokens, err := ListOpenAPITokens(db)
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, tok := range tokens {
		labels = append(labels, tok.Label)
	}
	if got := strings.Join(labels, ","); got != "no end,forgotten,replaced in time,past,week,month,far" {
		t.Errorf("order = %s", got)
	}
	// "past" and "no end" were both presented above. Nothing used the two others after their end.
	want := APITokenCounts{Active: 3, ExpiringSoon: 2, ExpiringUrgent: 1, ExpiredInUse: 2, NextExpiryDays: 6}
	if got := CountAPITokens(tokens, now); got != want {
		t.Errorf("counts = %+v, want %+v", got, want)
	}
	if got := CountAPITokens(nil, now); got != (APITokenCounts{}) {
		t.Errorf("counts without a token = %+v", got)
	}
	// 3 active tokens: 7 others can be created, whatever the number of expired ones.
	for i := range 8 {
		err := StoreAPIToken(db, uid, fmt.Sprintf("cap-%d", i), "cap", now.Add(300*day))
		if (err == nil) != (i < 7) {
			t.Errorf("token %d after the 3 active ones: %v", i+1, err)
		}
	}
	checkShortTokens(t)
	checkLastUse(t, db, driver)
	checkTokenNotices(t, db, driver)
}

// A short token is not announced at its creation: the delays follow its lifetime.
func checkShortTokens(t *testing.T) {
	t.Helper()
	now := time.Now().UTC()
	for _, c := range []struct {
		lifetime, left float64 // days
		want           string
	}{
		{365, 30.5, ""}, {365, 29.5, "medium"}, {365, 7.5, "medium"}, {365, 6.5, "high"},
		{90, 30.5, ""}, {90, 29.5, "medium"}, {90, 6.5, "high"},
		{30, 29.9, ""}, {30, 10.1, ""}, {30, 9.9, "medium"}, {30, 3.1, "medium"}, {30, 2.9, "high"},
		{5, 4.9, ""}, {5, 1.5, "medium"}, {5, 0.4, "high"},
	} {
		days := func(n float64) time.Duration { return time.Duration(n * 24 * float64(time.Hour)) }
		end := now.Add(days(c.left))
		tok := OpenAPIToken{ExpiresAt: end, CreatedAt: end.Add(-days(c.lifetime)).Format(time.RFC3339)}
		if _, severity, _ := apiTokenNotice(tok, now); severity != c.want {
			t.Errorf("%v days left of %v: %q, want %q", c.left, c.lifetime, severity, c.want)
		}
		n := CountAPITokens([]OpenAPIToken{tok}, now)
		if (n.ExpiringSoon == 1) != (c.want != "") || (n.ExpiringUrgent == 1) != (c.want == "high") {
			t.Errorf("%v days left of %v: counts = %+v", c.left, c.lifetime, n)
		}
	}
}

// The last use is written once per hour, not at each request.
func checkLastUse(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	lastUse := func() time.Time {
		t.Helper()
		var s sql.NullString
		if err := db.QueryRow(`SELECT last_used_at FROM user_api_tokens WHERE label = 'far'`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		last, _ := parseDBTimeString(s.String)
		return last
	}
	for _, c := range []struct {
		ago     time.Duration
		written bool
	}{{50 * time.Minute, false}, {70 * time.Minute, true}} {
		before := time.Now().Add(-c.ago).UTC().Truncate(time.Second)
		mustExec(t, db, `UPDATE user_api_tokens SET last_used_at = ? WHERE label = 'far'`, timeValue(driver, before))
		if _, err := CheckAPIToken(db, "far"); err != nil {
			t.Fatal(err)
		}
		if got := !lastUse().Equal(before); got != c.written {
			t.Errorf("a use after %s: written = %t, want %t", c.ago, got, c.written)
		}
	}
}

func checkTokenNotices(t *testing.T, db *sql.DB, driver string) {
	t.Helper()
	notices := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT COUNT(*) FROM security_notifications WHERE action LIKE 'api_token.%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	run := func(want int) {
		t.Helper()
		if _, err := NotifyAPITokens(db, driver); err != nil {
			t.Fatal(err)
		}
		if got := notices(); got != want {
			t.Errorf("%d notifications, want %d", got, want)
		}
	}
	// month, week, past and "no end"; neither far, forgotten, replaced, revoked nor disabled.
	run(4)
	var severity, details string
	if err := db.QueryRow(`SELECT severity, details FROM security_notifications WHERE action = 'api_token.expires_now'`).Scan(&severity, &details); err != nil {
		t.Fatal(err)
	}
	if severity != "high" || !strings.Contains(details, `"week" of svc@example.test`) {
		t.Errorf("notice = %s, %s", severity, details)
	}
	// The next run says nothing again, even after an acknowledgement.
	mustExec(t, db, `UPDATE security_notifications SET status = 'acknowledged'`)
	run(4)
	if n := 0; db.QueryRow(`SELECT COUNT(*) FROM security_notifications WHERE status <> 'acknowledged' OR occurrence_count > 1`).Scan(&n) != nil || n != 0 {
		t.Errorf("%d notifications came back", n)
	}
	// A new step is a new notification.
	mustExec(t, db, `UPDATE user_api_tokens SET expires_at = ? WHERE label = 'month'`, timeValue(driver, time.Now().Add(48*time.Hour)))
	run(5)
}
