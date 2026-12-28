package config

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// configFileMu makes the read, change and write of the configuration file one step.
var configFileMu sync.Mutex

// UpdateConfigFile applies change to the content of the configuration file. The file is
// replaced in one step, so a crash leaves the old file or the new one, never half of it,
// and it keeps its access rights: it contains secrets.
func UpdateConfigFile(change func(content map[string]interface{})) error {
	configFileMu.Lock()
	defer configFileMu.Unlock()

	path, err := ConfigFilePath("config.json")
	if err != nil {
		return err
	}
	// Replace the file behind a symbolic link, not the link.
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var content map[string]interface{}
	if err := json.Unmarshal(data, &content); err != nil {
		return err
	}
	if content == nil {
		content = map[string]interface{}{}
	}
	change(content)
	if data, err = json.MarshalIndent(content, "", "  "); err != nil {
		return err
	}
	return replaceFile(path, data)
}

// replaceFile writes data to a temporary file, then renames it to path.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp") // 0600
	if err != nil {
		return writeInPlace(path, data, err)
	}
	defer os.Remove(tmp.Name()) // nothing left to remove after the rename

	// The access rights are set before the secrets are written.
	accessErr := copyAccess(path, tmp.Name())
	if accessErr == nil {
		if _, err = tmp.Write(data); err == nil {
			err = tmp.Sync()
		}
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if accessErr != nil {
		return writeInPlace(path, data, accessErr)
	}
	if err != nil {
		return err // for example a full disk: the old file is intact
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return writeInPlace(path, data, err)
	}
	return nil
}

// writeInPlace writes the file as 2.0.0 did, when it cannot be replaced: the account may
// change the file but not its folder, or the file alone is mounted in a container. Any
// other cause is returned, and the file is left as it is.
func writeInPlace(path string, data []byte, cause error) error {
	if !errors.Is(cause, fs.ErrPermission) && !errors.Is(cause, syscall.EBUSY) && !errors.Is(cause, syscall.EROFS) {
		return cause
	}
	slog.Warn("[CONFIG] The configuration file cannot be replaced in one step, it is written in place. Give the service account the right to write in its folder", "error", cause)
	return os.WriteFile(path, data, 0600)
}
