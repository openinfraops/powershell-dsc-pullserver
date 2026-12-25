package state

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefault(t *testing.T) {
	st := Default()
	if st.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion = %d, want %d", st.SchemaVersion, SchemaVersion)
	}
	if st.Enrolment != "pending" {
		t.Fatalf("Enrolment = %q, want pending", st.Enrolment)
	}
	if st.Configs == nil {
		t.Fatalf("Configs must be a non-nil map")
	}
	if len(st.Configs) != 0 {
		t.Fatalf("Configs = %v, want empty", st.Configs)
	}
}

func TestLoadMissingReturnsDefault(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "state.json"))
	st, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion = %d", st.SchemaVersion)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := NewStore(path)
	want := Default()
	want.Enrolled = true
	want.Enrolment = "enrolled"
	want.AgentID = "550e8400-e29b-41d4-a716-446655440000"
	want.ConfigNames = []string{"app", "web"}
	want.Configs["app"] = ConfigState{Checksum: "checksum-a", AppliedAt: time.Now()}
	want.Configs["web"] = ConfigState{Checksum: "checksum-b", AppliedAt: time.Now()}
	want.LastRun = RunInfo{Type: RunTypeRefresh, Result: ResultOK, Checksum: "checksum-a"}
	if err := s.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !got.Enrolled || got.AgentID != want.AgentID {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if len(got.ConfigNames) != 2 || got.ConfigNames[0] != "app" || got.ConfigNames[1] != "web" {
		t.Fatalf("config names mismatch: %v", got.ConfigNames)
	}
	if got.Configs["app"].Checksum != "checksum-a" || got.Configs["web"].Checksum != "checksum-b" {
		t.Fatalf("per-config checksums mismatch: %+v", got.Configs)
	}
	if got.LastRun.Type != RunTypeRefresh || got.LastRun.Result != ResultOK {
		t.Fatalf("last run mismatch: %+v", got.LastRun)
	}
}

func TestAppliedChecksumOf(t *testing.T) {
	st := Default()
	st.ConfigNames = []string{"app"}
	st.Configs["app"] = ConfigState{Checksum: "the-app-checksum"}
	if got := st.AppliedChecksumOf("app"); got != "the-app-checksum" {
		t.Fatalf("AppliedChecksumOf(app) = %q", got)
	}
	if got := st.AppliedChecksumOf("missing"); got != "" {
		t.Fatalf("AppliedChecksumOf(missing) = %q, want empty", got)
	}
}

func TestLoadV1MigratesToV2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	// Write a schema-1 state that carries the old node-wide applied_checksum.
	v1 := `{"schema_version":1,"enrolled":true,"enrolment":"enrolled","agent_id":"id-1","applied_checksum":"old-checksum","config_names":["app"]}`
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	s := NewStore(path)
	st, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.SchemaVersion != 2 {
		t.Fatalf("SchemaVersion = %d, want 2", st.SchemaVersion)
	}
	if st.Configs == nil {
		t.Fatalf("Configs must be non-nil after migration")
	}
	if len(st.Configs) != 0 {
		t.Fatalf("Configs = %v, want empty after migration", st.Configs)
	}
	// The migrated value is written back.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(raw), `"schema_version": 2`) {
		t.Fatalf("migrated state not written back: %s", string(raw))
	}
}

func TestLoadNewerSchemaFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	v3 := `{"schema_version":3,"enrolled":true}`
	if err := os.WriteFile(path, []byte(v3), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	s := NewStore(path)
	if _, err := s.Load(); err == nil {
		t.Fatalf("Load of a newer schema must return an error")
	}
}

func TestUpdatePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := NewStore(path)
	if err := s.Update(func(st *State) error {
		st.Enrolled = true
		st.Enrolment = "enrolled"
		return nil
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !got.Enrolled || got.Enrolment != "enrolled" {
		t.Fatalf("Update not persisted: %+v", got)
	}
}

func TestSaveReplacesExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := NewStore(path)
	_ = s.Save(Default())
	second := Default()
	second.AgentID = "replaced"
	second.Enrolled = true
	if err := s.Save(second); err != nil {
		t.Fatalf("Save#2: %v", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.AgentID != "replaced" {
		t.Fatalf("AgentID = %q, want replaced", got.AgentID)
	}
}

func TestUpdateErrorAbortsSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := NewStore(path)
	if err := s.Update(func(st *State) error {
		return errors.New("boom")
	}); err == nil {
		t.Fatalf("Update with error should not persist")
	}
	if _, err := s.Load(); err != nil {
		// state file should not exist after a failed update
		t.Fatalf("unexpected: %v", err)
	}
}

// TestStateLockIsExclusive: two stores on one file, as the CLI and the service have,
// never lose an update, and a lock that is not released is an error after the wait.
// The second half uses another process.
func TestStateLockIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if os.Getenv("STATE_LOCK_CHILD") != "" {
		path = os.Getenv("STATE_LOCK_CHILD")
		if err := bumpRuns(NewStore(path), 50); err != nil {
			t.Fatal(err)
		}
		return
	}
	child := exec.Command(os.Args[0], "-test.run", "^TestStateLockIsExclusive$")
	child.Env = append(os.Environ(), "STATE_LOCK_CHILD="+path)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { done <- bumpRuns(NewStore(path), 50) }()
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if err := child.Wait(); err != nil {
		t.Fatalf("child process: %v", err)
	}
	st, err := NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Runs) != 150 {
		t.Fatalf("%d updates kept, want 150: two writers overwrote each other", len(st.Runs))
	}

	release, err := NewStore(path).lock()
	if err != nil {
		t.Fatal(err)
	}
	other := NewStore(path)
	other.lockWait = 100 * time.Millisecond
	if err := other.Update(func(*State) error { return nil }); err == nil {
		t.Fatal("Update must fail while another store holds the lock")
	}
	if err := other.Save(Default()); err == nil {
		t.Fatal("Save must fail while another store holds the lock")
	}
	release()
	if err := other.Update(func(*State) error { return nil }); err != nil {
		t.Fatalf("Update after the release: %v", err)
	}
}

func bumpRuns(s *Store, n int) error {
	for i := 0; i < n; i++ {
		if err := s.Update(func(st *State) error { st.Runs = append(st.Runs, RunInfo{}); return nil }); err != nil {
			return err
		}
	}
	return nil
}
