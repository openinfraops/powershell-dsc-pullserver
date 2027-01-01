package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

func TestRandomPasswordLength(t *testing.T) {
	pw, err := randomPassword(bootstrapAdminPasswordLen)
	if err != nil {
		t.Fatalf("randomPassword returned error: %v", err)
	}
	if len(pw) != bootstrapAdminPasswordLen {
		t.Fatalf("expected password length %d, got %d", bootstrapAdminPasswordLen, len(pw))
	}
}

func TestRandomPasswordCharset(t *testing.T) {
	pw, err := randomPassword(bootstrapAdminPasswordLen)
	if err != nil {
		t.Fatalf("randomPassword returned error: %v", err)
	}
	for _, c := range pw {
		if !strings.ContainsRune(bootstrapAdminAlphabet, c) {
			t.Fatalf("password contains character %q outside the allowed alphabet", c)
		}
	}
}

func TestRandomPasswordUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		pw, err := randomPassword(bootstrapAdminPasswordLen)
		if err != nil {
			t.Fatalf("randomPassword returned error: %v", err)
		}
		if seen[pw] {
			t.Fatalf("duplicate password generated: %q", pw)
		}
		seen[pw] = true
	}
}

func TestRandomPasswordRejectsNonPositiveLength(t *testing.T) {
	if _, err := randomPassword(0); err == nil {
		t.Fatal("expected error for length 0")
	}
	if _, err := randomPassword(-1); err == nil {
		t.Fatal("expected error for negative length")
	}
}

// The generated password meets every policy that an administrator can choose (#74).
func TestBootstrapPasswordMeetsEveryPolicy(t *testing.T) {
	if bootstrapAdminPasswordLen < store.HighestPasswordMinLength {
		t.Fatalf("%d characters, the policy can ask for %d", bootstrapAdminPasswordLen, store.HighestPasswordMinLength)
	}
	policy := store.PasswordPolicy{MinLength: store.HighestPasswordMinLength, RequireUpper: true, RequireLower: true, RequireDigit: true, RequireSpecial: true, RefusePersonal: true}
	for i := 0; i < 500; i++ {
		password, err := bootstrapPassword()
		if err != nil {
			t.Fatal(err)
		}
		if unmet := policy.Check(password, "Admin", "User", bootstrapAdminEmail); unmet != nil {
			t.Fatalf("password %d does not meet: %v", i, unmet)
		}
	}
}

// The first administrator must choose another password at the first sign-in, by default.
func TestBootstrapAdminMustChangePassword(t *testing.T) {
	db, err := store.OpenDB(&config.DBConfig{Driver: "sqlite", Database: filepath.Join(t.TempDir(), "test.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	settings, err := store.ReadAuthenticationSettings(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := insertBootstrapAdmin(db, "sqlite", "hash", settings.ChangeAtFirstSignIn); err != nil {
		t.Fatal(err)
	}
	var mustChange bool
	if err := db.QueryRow(`SELECT must_change_password FROM users WHERE email = ? AND role = 'admin'`, bootstrapAdminEmail).Scan(&mustChange); err != nil || !mustChange {
		t.Errorf("must change = %t, %v", mustChange, err)
	}
}
