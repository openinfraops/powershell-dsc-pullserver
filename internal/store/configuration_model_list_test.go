package store

import (
	"database/sql"
	"errors"
	"reflect"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

func TestConfigurationList(t *testing.T) { checkConfigurationList(t, setupRolloutDB(t)) }

func checkConfigurationList(t *testing.T, db *sql.DB) {
	t.Helper()
	// c and d have the same date: the id decides.
	for _, v := range [][3]string{
		{"a-20260101_000000.000", "a", "2026-01-01 00:00:00"}, {"a", "a", "2026-01-04 00:00:00"},
		{"c", "c", "2026-01-02 00:00:00"}, {"d", "d", "2026-01-02 00:00:00"}, {"b", "b", "2026-01-03 00:00:00"},
	} {
		rc3Exec(t, db, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, mof_sha256, upload_date) VALUES (?, ?, 'x', ?, 'SHA', ?)`, v[0], v[1], []byte("mof "+v[0]), v[2])
	}
	for _, c := range []struct {
		filter ConfigurationListFilter
		want   []string
	}{
		{ConfigurationListFilter{}, []string{"a", "b", "d", "c", "a-20260101_000000.000"}},
		{ConfigurationListFilter{Limit: 2}, []string{"a", "b"}},
		{ConfigurationListFilter{Limit: 2, Offset: 2}, []string{"d", "c"}},
		{ConfigurationListFilter{Offset: 3}, []string{"c", "a-20260101_000000.000"}},
		{ConfigurationListFilter{Offset: 9}, nil},
		{ConfigurationListFilter{CurrentOnly: true}, []string{"a", "b", "c", "d"}},
		{ConfigurationListFilter{CurrentOnly: true, Limit: 1, Offset: 1}, []string{"b"}},
	} {
		list, err := ListConfigurationVersions(db, c.filter)
		if err != nil {
			t.Fatalf("%+v: %v", c.filter, err)
		}
		var got []string
		for _, cm := range list {
			got = append(got, cm.Name)
			if cm.MofFile != nil || cm.MofSHA256 != "SHA" || cm.UploadDate.Year() != 2026 {
				t.Errorf("%+v: %+v", c.filter, cm)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v = %v, want %v", c.filter, got, c.want)
		}
	}

	list, err := ListConfigurationVersions(db, ConfigurationListFilter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := ReadConfigurationContent(db, &list[0]); err != nil || string(list[0].MofFile) != "mof a" {
		t.Errorf("content = %q (%v)", list[0].MofFile, err)
	}
	list[0].ID = 999999
	if err := ReadConfigurationContent(db, &list[0]); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("deleted version: %v, want sql.ErrNoRows", err)
	}
}

// A configuration published between two pages does not hide another one.
func TestConfigurationPagesDuringAPublication(t *testing.T) {
	db := setupRolloutDB(t)
	for _, n := range []string{"a", "b", "c", "d"} {
		seedConfig(t, db, n, "v1")
		rc3Exec(t, db, `UPDATE configuration_model SET original_name = name WHERE name = ?`, n)
	}
	seen := map[string]bool{}
	for page := 0; page < 2; page++ {
		list, err := ListConfigurationVersions(db, ConfigurationListFilter{CurrentOnly: true, Limit: 2, Offset: 2 * page})
		if err != nil {
			t.Fatal(err)
		}
		for _, cm := range list {
			seen[cm.Name] = true
		}
		if _, err := ImportCompiledConfigurations(db, []service.CompiledConfiguration{{Name: "a", Data: []byte("v2")}}); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 4 {
		t.Errorf("configurations read: %v, want a, b, c and d", seen)
	}
}
