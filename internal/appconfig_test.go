package internal

import (
	"os"
	"path/filepath"
	"testing"
)

// writeConfig writes the given JSON to a temp config.json and returns its path.
func writeConfig(t *testing.T, json string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(json), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return p
}

// An absent enable_client_cert_validation key must load as a nil pointer and
// resolve to the secure-by-default true (see HTTPConfig.ClientCertValidationEnabled).
func TestLoadAppConfigAbsentClientCertDefaultsSecure(t *testing.T) {
	path := writeConfig(t, `{"dsc_pullserver":{"enable_https":true}}`)
	cfg, err := LoadAppConfig(path)
	if err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}
	if cfg.DSCPullServer.EnableClientCertValidation != nil {
		t.Fatalf("absent key must leave the pointer nil, got %v", cfg.DSCPullServer.EnableClientCertValidation)
	}
	if !cfg.DSCPullServer.ClientCertValidationEnabled() {
		t.Fatalf("absent enable_client_cert_validation must default to true (secure)")
	}
}

// An explicit false in config.json is an intentional opt-out and is preserved.
func TestLoadAppConfigExplicitFalsePreserved(t *testing.T) {
	path := writeConfig(t, `{"dsc_pullserver":{"enable_https":false,"enable_client_cert_validation":false}}`)
	cfg, err := LoadAppConfig(path)
	if err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}
	if cfg.DSCPullServer.ClientCertValidationEnabled() {
		t.Fatalf("explicit false must be preserved (opt-out), got true")
	}
	if cfg.DSCPullServer.EnableClientCertValidation == nil || *cfg.DSCPullServer.EnableClientCertValidation {
		t.Fatalf("expected a non-nil false pointer, got %v", cfg.DSCPullServer.EnableClientCertValidation)
	}
}

// An explicit true in config.json is preserved.
func TestLoadAppConfigExplicitTruePreserved(t *testing.T) {
	path := writeConfig(t, `{"dsc_pullserver":{"enable_https":true,"enable_client_cert_validation":true}}`)
	cfg, err := LoadAppConfig(path)
	if err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}
	if !cfg.DSCPullServer.ClientCertValidationEnabled() {
		t.Fatalf("explicit true must be preserved")
	}
}
