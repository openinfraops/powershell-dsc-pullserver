// Package scripts embeds the .ps1 scripts (go:embed) plus their expected
// SHA-256 hashes (WP6).
package scripts

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"sort"
)

//go:embed *.ps1
var content embed.FS

// Argument value patterns (review S3). They constrain the value that follows a
// switch so no unvalidated server text reaches a script argument. A value is
// rejected before the script runs when it does not match.
const (
	// absPathRe matches an absolute path (Windows drive or a rooted POSIX path)
	// with no shell metacharacters or control characters.
	absPathRe = `^([A-Za-z]:[\\/]|/)[^;|&<>\r\n]*$`
	// thumbprintRe matches a certificate thumbprint (SHA-1, 40 hex chars).
	thumbprintRe = `^[0-9a-fA-F]{40}$`
)

// Script identifies an embedded PowerShell script.
type Script struct {
	// Name is the script's short name (e.g. "lcm"), also used as a log/trace
	// label and as the validation key.
	Name string
	// Filename is the embedded .ps1 file name (e.g. "lcm.ps1").
	Filename string
	// Path is the canonical name you pass to Load (e.g. "lcm").
	Path string
	// PermittedArgs are the allow-listed arguments for this script (WP6):
	// psrun rejects any argument not in this list.
	PermittedArgs []string
	// ArgValuePatterns, when set for a switch, constrains the value that follows
	// it (keyed by the switch without the leading dash, e.g. "RunDir"). A value
	// that fails the pattern is rejected (review S3) so no unvalidated server text
	// reaches a script argument.
	ArgValuePatterns map[string]string
}

// scripts is the registry of embedded scripts. Order is deterministic.
var scripts = []Script{
	{
		Name:          "lcm",
		Filename:      "lcm.ps1",
		Path:          "lcm",
		PermittedArgs: []string{"get", "test", "apply"},
	},
	{
		Name:          "apply",
		Filename:      "apply.ps1",
		Path:          "apply",
		PermittedArgs: []string{"-RunDir", "-ModulePath", "-Force", "-ShowVerbose", "RunDir", "ModulePath", "Force", "ShowVerbose"},
		ArgValuePatterns: map[string]string{
			"RunDir":     absPathRe,
			"ModulePath": absPathRe,
		},
	},
	{
		Name:          "report",
		Filename:      "report.ps1",
		Path:          "report",
		PermittedArgs: []string{"-Json", "Json"},
	},
	{
		Name:          "test-state",
		Filename:      "test-state.ps1",
		Path:          "test-state",
		PermittedArgs: []string{"-Json", "Json"},
	},
	{
		Name:          "get-lcm-settings",
		Filename:      "get-lcm-settings.ps1",
		Path:          "get-lcm-settings",
		PermittedArgs: []string{},
	},
	{
		Name:          "set-lcm-agent-mode",
		Filename:      "set-lcm-agent-mode.ps1",
		Path:          "set-lcm-agent-mode",
		PermittedArgs: []string{"-WorkDir", "WorkDir", "-CertificateID", "CertificateID"},
		ArgValuePatterns: map[string]string{
			"WorkDir":       absPathRe,
			"CertificateID": thumbprintRe,
		},
	},
	{
		Name:          "clean-lcm",
		Filename:      "clean-lcm.ps1",
		Path:          "clean-lcm",
		PermittedArgs: []string{"-ConfigurationDir", "ConfigurationDir", "-BackupDir", "BackupDir"},
		ArgValuePatterns: map[string]string{
			"ConfigurationDir": absPathRe,
			"BackupDir":        absPathRe,
		},
	},
	{
		Name:          "restore-lcm-mode",
		Filename:      "restore-lcm-mode.ps1",
		Path:          "restore-lcm-mode",
		PermittedArgs: []string{"-WorkDir", "WorkDir", "-SettingsFile", "SettingsFile"},
		ArgValuePatterns: map[string]string{
			"WorkDir":      absPathRe,
			"SettingsFile": absPathRe,
		},
	},
	{
		Name:          "agent-certificate",
		Filename:      "agent-certificate.ps1",
		Path:          "agent-certificate",
		PermittedArgs: []string{"-ImportFile", "ImportFile", "-Remove", "Remove"},
		ArgValuePatterns: map[string]string{
			"ImportFile": absPathRe,
			"Remove":     thumbprintRe,
		},
	},
}

// Load returns the contents of a script by its Path. It verifies the bytes
// against the embedded SHA-256 hash, so a tampered or corrupted script is
// rejected. It is the only way psrun reads a script.
//
// The bytes are normalised (UTF-8 BOM stripped, CRLF -> LF) before hashing so a
// checkout that rewrites line endings (git core.autocrlf) does not trip the
// integrity check: the hash covers the canonical content, not the checkout's
// raw bytes.
func Load(path string) ([]byte, error) {
	meta, ok := lookup(path)
	if !ok {
		return nil, fmt.Errorf("scripts: unknown script %q", path)
	}
	data, err := content.ReadFile(meta.Filename)
	if err != nil {
		return nil, fmt.Errorf("scripts: read %s: %w", meta.Filename, err)
	}
	data = normalize(data)
	want, ok := hashes[meta.Filename]
	if !ok {
		return nil, fmt.Errorf("scripts: no hash registered for %s", meta.Filename)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("scripts: %s hash mismatch (possible tampering)", meta.Filename)
	}
	return data, nil
}

// normalize strips a UTF-8 BOM (if present) and converts CRLF line endings to LF,
// so the embedded script content is stable regardless of how git checked the
// file out. It is used by Load and by the tests so they hash the canonical
// content.
func normalize(data []byte) []byte {
	// Strip a leading UTF-8 BOM, which some Windows editors add to .ps1 files.
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}
	if bytes.Contains(data, []byte("\r\n")) {
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	}
	return data
}

// Lookup returns the script metadata for a path, if present.
func Lookup(path string) (Script, bool) {
	return lookup(path)
}

func lookup(path string) (Script, bool) {
	for _, s := range scripts {
		if s.Path == path {
			return s, true
		}
	}
	return Script{}, false
}

// Names lists the loadable script paths, sorted.
func Names() []string {
	out := make([]string, 0, len(scripts))
	for _, s := range scripts {
		out = append(out, s.Path)
	}
	sort.Strings(out)
	return out
}

// All returns a copy of the registered scripts.
func All() []Script {
	out := make([]Script, len(scripts))
	copy(out, scripts)
	return out
}

// hashes holds the expected SHA-256 of each embedded script, in lowercase hex.
// It is kept in sync with the actual .ps1 files; a mismatch causes Load to fail
// (WP6). Regenerate with: Get-FileHash internal/agent/scripts/*.ps1 -Algorithm SHA256.
var hashes = map[string]string{
	"lcm.ps1":                "8b91fcc5360e990f7b2aee6288e4ccc2a76def982c14bddea6ae20ef31a4d626",
	"apply.ps1":              "7520e1739cdcff8b2e470b4078aa86d8f66369e92cd5b51a4ee9f298f2513a75",
	"report.ps1":             "e1d6353bda914784e5173a94aa1736d5292bfbee1ab00b35c03e0f06735c8ea5",
	"test-state.ps1":         "f8e05dd2a3499613a1a05824319f1b57ca546116a0d32ec1c4ec173dbf49421b",
	"get-lcm-settings.ps1":   "a11ff9567775d112c21c6b76b2969b54fc58a9967b8083a1e707cb588dad9b27",
	"set-lcm-agent-mode.ps1": "0e60039b9f025bba6f0185180000d2093cbf69e9467c4bd346719fdff229816a",
	"clean-lcm.ps1":          "a28b31a3a238f9aeca69862e58a42fb1f2a294e827ad5aa9c495a87315a693bd",
	"restore-lcm-mode.ps1":   "7c7944cb67d1311226e6435186f107c6353a99541fbae7d17f00027861f8d97f",
	"agent-certificate.ps1":  "7fadc8a268bf1669cdc74dac7350484faf10be420696be523cd44cfdf76d873f",
}

// hashFor computes the lowercase hex SHA-256 of data (tests).
func hashFor(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Normalize strips a UTF-8 BOM (if present) and converts CRLF line endings to LF.
// It is exported so psrun can hash the on-disk script bytes in the same canonical
// form used when the embedded hash was computed (review S2).
func Normalize(data []byte) []byte { return normalize(data) }

// SHA256 returns the registered expected SHA-256 (lowercase hex) for a script
// filename. It is used by psrun to re-verify a script on disk before running it.
func SHA256(filename string) (string, error) {
	want, ok := hashes[filename]
	if !ok {
		return "", fmt.Errorf("scripts: no hash registered for %s", filename)
	}
	return want, nil
}
