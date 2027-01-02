package config

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/utils"
)

// configFileOverride, when set, overrides the location of the configuration
// file. It is set by the --config flag (see main.go) and may also come from
// the DSC_CONFIG environment variable. When empty, the default file
// ("config.json") is resolved next to the executable.
var configFileOverride string

// SetConfigFile records a configuration file override from the --config flag.
func SetConfigFile(path string) {
	if path != "" {
		configFileOverride = path
	}
}

// ConfigFilePath returns the effective configuration file path.
//
// Precedence, highest first:
//  1. the --config override registered via SetConfigFile,
//  2. the DSC_CONFIG environment variable,
//  3. the supplied defaultName (normally "config.json").
//
// Absolute paths are used as-is. Relative paths are resolved next to the
// executable, so a Windows service finds its configuration regardless of the
// working directory (the SCM starts the process in system32).
func ConfigFilePath(defaultName string) (string, error) {
	path := defaultName
	if configFileOverride != "" {
		path = configFileOverride
	} else if env := os.Getenv("DSC_CONFIG"); env != "" {
		path = env
	}
	if path == "" {
		path = "config.json"
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}
	exePath, err := utils.ExePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exePath), path), nil
}

// GetSAMLUserMapping reads the user_mapping from the config
func GetSAMLUserMapping() (map[string]string, error) {
	var mapping map[string]string
	// Read the raw JSON field
	configPath, err := ConfigFilePath("config.json")
	if err != nil {
		return nil, err
	}
	f, err := os.Open(configPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	var raw map[string]interface{}
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	samlRaw, ok := raw["saml"].(map[string]interface{})
	if !ok {
		return nil, nil
	}
	userMappingRaw, ok := samlRaw["user_mapping"].(map[string]interface{})
	if !ok {
		return nil, nil
	}
	mapping = make(map[string]string)
	for k, v := range userMappingRaw {
		if s, ok := v.(string); ok {
			mapping[k] = s
		}
	}
	return mapping, nil
}

func LoadAppConfig(path string) (*AppConfig, error) {
	absPath, err := ConfigFilePath(path)
	if err != nil {
		return nil, err
	}
	// SAST (Aikido #nosec): the "file inclusion" flagged on os.Open below is NOT
	// applicable. absPath is produced by ConfigFilePath from, in precedence
	// order, the --config CLI flag, the DSC_CONFIG environment variable, or the
	// fixed default "config.json" (resolved relative to the executable). These
	// are server-administrator inputs supplied at process startup, never
	// attacker-controlled HTTP data, so there is no path to a user-selected
	// file. Kept as documentational suppression; see Aikido.
	// nosec
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cfg AppConfig
	dec := json.NewDecoder(f)
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := cfg.WebUI.validateSession(); err != nil {
		return nil, err
	}
	return &cfg, nil
}
