package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

func sha256Uppercase(data []byte) string {
	sum := sha256.Sum256(data)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// TestMofSHA256MatchesSum verifies the single checksum helper returns the
// uppercase hex of sha256.Sum256 (spec §8.4).
func TestMofSHA256MatchesSum(t *testing.T) {
	data := []byte("instance of some mof ;")
	if got, want := MofSHA256(data), sha256Uppercase(data); got != want {
		t.Fatalf("MofSHA256 = %q, want %q", got, want)
	}
	if got := MofSHA256([]byte("")); got != sha256Uppercase([]byte("")) {
		t.Fatalf("MofSHA256(empty) = %q, want %q", got, sha256Uppercase([]byte("")))
	}
}

// assertStoredSHA256 reads configuration_model.mof_sha256 for a name and asserts
// it equals the expected hash.
func assertStoredSHA256(t *testing.T, db *sql.DB, name, want string) {
	t.Helper()
	var got sql.NullString
	if err := db.QueryRow(`SELECT mof_sha256 FROM configuration_model WHERE LOWER(name) = LOWER(?)`, name).Scan(&got); err != nil {
		t.Fatalf("read mof_sha256 for %s: %v", name, err)
	}
	if !got.Valid || got.String != want {
		t.Fatalf("mof_sha256 for %s = %q (valid=%v), want %q", name, got.String, got.Valid, want)
	}
}

// TestEveryWritePathSetsMofSHA256 drives every write path of the blob (the store
// insert used by the API upload, the store update used by edit/revert, and the
// repository-sync insert) and asserts the stored mof_sha256 equals the hash of
// the stored blob afterwards (spec §8.4).
func TestEveryWritePathSetsMofSHA256(t *testing.T) {
	db := setupRolloutDB(t)
	name := "cfg"

	// 1. API upload path -> CreateConfigurationModel.
	cm := &schema.ConfigurationModel{Name: name, UploadedBy: "admin", OriginalName: &name, MofFile: []byte("v1")}
	if _, err := CreateConfigurationModel(db, cm); err != nil {
		t.Fatalf("CreateConfigurationModel: %v", err)
	}
	loadConfigID(t, db, name, &cm.ID)
	assertStoredSHA256(t, db, name, MofSHA256([]byte("v1")))

	// 2. Edit / revert blob rewrite -> UpdateConfigurationModel (cm.ID is now set
	// from the insert above).
	cm.Name = name
	cm.MofFile = []byte("v2")
	if _, err := UpdateConfigurationModel(db, cm); err != nil {
		t.Fatalf("UpdateConfigurationModel: %v", err)
	}
	assertStoredSHA256(t, db, name, MofSHA256([]byte("v2")))

	// 3. Repository synchronisation -> ImportCompiledConfigurations.
	if _, err := ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "synccfg", Data: []byte("sync-mof")}}); err != nil {
		t.Fatalf("ImportCompiledConfigurations: %v", err)
	}
	assertStoredSHA256(t, db, "synccfg", MofSHA256([]byte("sync-mof")))
}

// TestUpdateConfigurationModelRewritesHash is the dedicated regression test for
// a write path that replaces the blob: the checksum column must follow (spec
// §8.6 risk mitigation).
func TestUpdateConfigurationModelRewritesHash(t *testing.T) {
	db := setupRolloutDB(t)
	name := "cfg"
	cm := &schema.ConfigurationModel{Name: name, UploadedBy: "admin", OriginalName: &name, MofFile: []byte("old")}
	if _, err := CreateConfigurationModel(db, cm); err != nil {
		t.Fatalf("create: %v", err)
	}
	loadConfigID(t, db, name, &cm.ID)
	assertStoredSHA256(t, db, name, MofSHA256([]byte("old")))

	cm.MofFile = []byte("brand-new")
	if _, err := UpdateConfigurationModel(db, cm); err != nil {
		t.Fatalf("update: %v", err)
	}
	assertStoredSHA256(t, db, name, MofSHA256([]byte("brand-new")))
}

// TestBackfillFillsExistingRows builds a pre-2.0 (rc2-shaped) database holding a
// configuration_model row without the mof_sha256 column, upgrades it and runs
// the Go backfill: every row is filled with the correct hash, the row count is
// unchanged and the blobs are untouched (spec §8.4).
func TestBackfillFillsExistingRows(t *testing.T) {
	db := buildLegacyUpgradeDB(t) // seeds configuration_model with mof 'document'
	if err := Migrate(db, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	beforeCount := countTableRows(t, db, "configuration_model")
	if beforeCount != 1 {
		t.Fatalf("expected 1 configuration row, got %d", beforeCount)
	}
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("BackfillMofSHA256: %v", err)
	}
	// The seeded blob is x'646f63756d656e74' == "document".
	assertStoredSHA256(t, db, "base", MofSHA256([]byte("document")))
	if afterCount := countTableRows(t, db, "configuration_model"); afterCount != beforeCount {
		t.Fatalf("row count changed: %d -> %d", beforeCount, afterCount)
	}
	// The blob is untouched.
	var mof []byte
	if err := db.QueryRow(`SELECT mof_file FROM configuration_model WHERE name = 'base'`).Scan(&mof); err != nil {
		t.Fatalf("read blob: %v", err)
	}
	if string(mof) != "document" {
		t.Fatalf("blob changed to %q", string(mof))
	}
}

// TestBackfillIsIdempotentAndFast verifies a second backfill run changes nothing
// (there is no row left to update) and returns nil (spec §8.4).
func TestBackfillIsIdempotentAndFast(t *testing.T) {
	db := setupRolloutDB(t)
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('a','t',?)`, []byte("x")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file, mof_sha256) VALUES ('b','t',?,?)`, []byte("y"), MofSHA256([]byte("y"))); err != nil {
		t.Fatalf("seed b: %v", err)
	}
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("backfill 1: %v", err)
	}
	first := readStoredSHA256(t, db, "a")
	if first != MofSHA256([]byte("x")) {
		t.Fatalf("first backfill = %q, want %q", first, MofSHA256([]byte("x")))
	}
	// Second run: nothing left to update.
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("backfill 2: %v", err)
	}
	if got := readStoredSHA256(t, db, "a"); got != first {
		t.Fatalf("second backfill changed 'a' to %q", got)
	}
	var unset int
	if err := db.QueryRow(`SELECT COUNT(*) FROM configuration_model WHERE mof_sha256 IS NULL OR mof_sha256 = ''`).Scan(&unset); err != nil {
		t.Fatalf("count unset: %v", err)
	}
	if unset != 0 {
		t.Fatalf("second backfill left %d row(s) without mof_sha256", unset)
	}
}

// TestBackfillNeverBlocksStartup verifies the backfill returns nil (does not fail
// startup) on an empty configuration_model and on a populated one, including when
// a row has a missing hash (the lazy fallback in currentChecksumForConfig covers it).
func TestBackfillNeverBlocksStartup(t *testing.T) {
	db := setupRolloutDB(t)
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("backfill on empty db: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('a','t',?)`, []byte("x")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := BackfillMofSHA256(db); err != nil {
		t.Fatalf("backfill on populated db: %v", err)
	}
}

// TestCurrentChecksumFallbackRepairsMissingValue verifies currentChecksumForConfig
// reads mof_sha256, and that a NULL/empty column is lazily repaired from the blob
// (the hash is returned and the column is set) — spec §8.4.
func TestCurrentChecksumFallbackRepairsMissingValue(t *testing.T) {
	db := setupRolloutDB(t)
	content := []byte("content-v1")
	if _, err := db.Exec(`INSERT INTO configuration_model (name, uploaded_by, mof_file) VALUES ('cfg','t',?)`, content); err != nil {
		t.Fatalf("seed: %v", err)
	}
	want := MofSHA256(content)
	if got := currentChecksumForConfig(db, "cfg"); got != want {
		t.Fatalf("currentChecksumForConfig = %q, want %q", got, want)
	}
	// The column is now set (repaired).
	assertStoredSHA256(t, db, "cfg", want)
}

// loadConfigID fetches the row id of a configuration by name into *id. The store
// Create path does not populate the struct's ID, so tests that then call Update
// (which keys on ID) must load it; this mirrors the production flow which reads
// the model via GetConfigurationModel before editing.
func loadConfigID(t *testing.T, db *sql.DB, name string, id *int64) {
	t.Helper()
	if err := db.QueryRow(`SELECT id FROM configuration_model WHERE LOWER(name) = LOWER(?)`, name).Scan(id); err != nil {
		t.Fatalf("read id for %s: %v", name, err)
	}
}

func readStoredSHA256(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	var got sql.NullString
	if err := db.QueryRow(`SELECT mof_sha256 FROM configuration_model WHERE LOWER(name) = LOWER(?)`, name).Scan(&got); err != nil {
		t.Fatalf("read mof_sha256 for %s: %v", name, err)
	}
	return got.String
}
