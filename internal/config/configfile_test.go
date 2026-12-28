package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
)

func configFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DSC_CONFIG", path)
	return path
}

func readConfig(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var content map[string]interface{}
	if err := json.Unmarshal(data, &content); err != nil {
		t.Fatalf("%v in %s", err, data)
	}
	return content
}

// identity returns the information of the file that is at path now. Windows only reads
// the identity of a file when it is compared: SameFile reads it before the file changes.
func identity(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	os.SameFile(info, info)
	return info
}

func onlyFile(t *testing.T, path string) {
	t.Helper()
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("a temporary file was left: %v", entries)
	}
}

func set(key string) func(map[string]interface{}) {
	return func(c map[string]interface{}) { c[key] = true }
}

func TestUpdateConfigFile(t *testing.T) {
	path := configFile(t, `{"kept": "value"}`)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0640); err != nil {
			t.Fatal(err)
		}
	}
	before := identity(t, path)
	if err := UpdateConfigFile(set("new")); err != nil {
		t.Fatal(err)
	}
	if c := readConfig(t, path); c["kept"] != "value" || c["new"] != true {
		t.Errorf("content: %v", c)
	}
	after := identity(t, path)
	if os.SameFile(before, after) {
		t.Error("the file was written in place")
	}
	if before.Mode() != after.Mode() {
		t.Errorf("mode %v, want %v", after.Mode(), before.Mode())
	}
	onlyFile(t, path)
}

// Two pages of the console saved at the same time: no change is lost.
func TestUpdateConfigFile_Concurrent(t *testing.T) {
	path := configFile(t, `{}`)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := UpdateConfigFile(set(strconv.Itoa(i))); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if c := readConfig(t, path); len(c) != 20 {
		t.Errorf("%d changes kept, want 20", len(c))
	}
}

func TestUpdateConfigFile_InvalidFileIsKept(t *testing.T) {
	path := configFile(t, `{"half":`)
	if err := UpdateConfigFile(set("new")); err == nil {
		t.Fatal("no error")
	}
	if data, _ := os.ReadFile(path); string(data) != `{"half":` {
		t.Errorf("content: %s", data)
	}
}

func TestUpdateConfigFile_SymbolicLink(t *testing.T) {
	path := configFile(t, `{}`)
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Skip(err)
	}
	t.Setenv("DSC_CONFIG", link)
	if err := UpdateConfigFile(set("new")); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Lstat(link); info.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced by a file")
	}
	if c := readConfig(t, path); c["new"] != true {
		t.Errorf("content: %v", c)
	}
}

// The account may write the file but not its folder: the file is written, as before 2.0.1.
func TestUpdateConfigFile_ReadOnlyFolder(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("the mode of the folder does not stop this account")
	}
	path := configFile(t, `{}`)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	if err := UpdateConfigFile(set("new")); err != nil {
		t.Fatal(err)
	}
	if c := readConfig(t, path); c["new"] != true {
		t.Errorf("content: %v", c)
	}
}

// A full disk, for example, must not lead to the write in place.
func TestWriteInPlace_OtherCause(t *testing.T) {
	path := configFile(t, `{"old":true}`)
	cause := errors.New("no space left")
	if err := writeInPlace(path, []byte(`{}`), cause); !errors.Is(err, cause) {
		t.Errorf("error: %v", err)
	}
	if c := readConfig(t, path); c["old"] != true {
		t.Errorf("content: %v", c)
	}
}
