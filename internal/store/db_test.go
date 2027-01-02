package store

import (
	"testing"

	"github.com/microsoft/go-mssqldb/msdsn"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

func TestBuildMSDSN_EncodesCredentials(t *testing.T) {
	cfg := &config.DBConfig{
		Driver:   "sqlserver",
		Server:   "db.corp.local",
		Port:     1433,
		User:     "sa@corp",
		Password: "p@ss:/word?x#y&z",
		Database: "my db",
	}
	dsn := buildMSDSN(cfg)

	// The raw password must never appear verbatim in the DSN userinfo.
	if contains(dsn, "p@ss://") || contains(dsn, ":/word") {
		t.Fatalf("credentials were not escaped in DSN: %s", dsn)
	}

	parsed, err := msdsn.Parse(dsn)
	if err != nil {
		t.Fatalf("msdsn.Parse(%q): %v", dsn, err)
	}
	if parsed.User != cfg.User {
		t.Fatalf("round-tripped user = %q, want %q", parsed.User, cfg.User)
	}
	if parsed.Password != cfg.Password {
		t.Fatalf("round-tripped password = %q, want %q", parsed.Password, cfg.Password)
	}
	if parsed.Database != cfg.Database {
		t.Fatalf("round-tripped database = %q, want %q", parsed.Database, cfg.Database)
	}
	if parsed.Host != cfg.Server || parsed.Port != uint64(cfg.Port) {
		t.Fatalf("round-tripped host/port = %q:%d, want %s:%d", parsed.Host, parsed.Port, cfg.Server, cfg.Port)
	}
}

func contains(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestBuildMSDSN_DefaultEncryptsAndValidatesCert(t *testing.T) {
	// Absent use_encryption (nil) => encrypt=true, trustservercertificate=false.
	cfg := &config.DBConfig{Driver: "sqlserver", Server: "db", Port: 1433, User: "u", Password: "p", Database: "d"}
	dsn := buildMSDSN(cfg)
	parsed, err := msdsn.Parse(dsn)
	if err != nil {
		t.Fatalf("msdsn.Parse(%q): %v", dsn, err)
	}
	if parsed.Encryption != msdsn.EncryptionRequired {
		t.Fatalf("expected EncryptionRequired, got %d", parsed.Encryption)
	}
	if parsed.TLSConfig == nil {
		t.Fatalf("expected TLSConfig to be set when encrypt=true")
	}
	if parsed.TLSConfig.InsecureSkipVerify {
		t.Fatalf("default trustservercertificate=false must validate the server certificate")
	}
}

func TestBuildMSDSN_ExplicitEncryptionFalse(t *testing.T) {
	cfg := &config.DBConfig{
		Driver: "sqlserver", Server: "db", Port: 1433, User: "u", Password: "p", Database: "d",
		UseEncryption: config.Ptr(false),
	}
	dsn := buildMSDSN(cfg)
	parsed, err := msdsn.Parse(dsn)
	if err != nil {
		t.Fatalf("msdsn.Parse(%q): %v", dsn, err)
	}
	if parsed.Encryption != msdsn.EncryptionDisabled {
		t.Fatalf("expected EncryptionDisabled, got %d", parsed.Encryption)
	}
	if parsed.TLSConfig != nil {
		t.Fatalf("expected no TLSConfig when encryption is disabled")
	}
}

func TestBuildMSDSN_TrustServerCertificate(t *testing.T) {
	cfg := &config.DBConfig{
		Driver: "sqlserver", Server: "db", Port: 1433, User: "u", Password: "p", Database: "d",
		TrustServerCertificate: true,
	}
	dsn := buildMSDSN(cfg)
	parsed, err := msdsn.Parse(dsn)
	if err != nil {
		t.Fatalf("msdsn.Parse(%q): %v", dsn, err)
	}
	if parsed.TLSConfig == nil || !parsed.TLSConfig.InsecureSkipVerify {
		t.Fatalf("expected TLSConfig with InsecureSkipVerify=true when trust_server_certificate is set")
	}
}
