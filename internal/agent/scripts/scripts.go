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
		PermittedArgs: []string{"-RunDir", "-ModulePath", "-Force", "RunDir", "ModulePath", "Force"},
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
		Name:          "new-agent-certificate",
		Filename:      "new-agent-certificate.ps1",
		Path:          "new-agent-certificate",
		PermittedArgs: []string{},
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
	"lcm.ps1":                   "14094022b1b0da4c81137d2ea0cf43a5e8d89d71f49e12c7efd1da2b069cbdd0",
	"apply.ps1":                 "ff2419d1f519097db86fdece6031f6f2b13dac11eef666bc2bf8fae36e844945",
	"report.ps1":                "a339a3dff990a74bc49630b724fc2d5834e6cc7f9965cc179d1e607c0c194ffd",
	"test-state.ps1":            "3fdd34b9a8f48c7fc80b2641bf2ba1305b5a91f7d4d36cc75eaab917a0d088fd",
	"get-lcm-settings.ps1":      "2aa4280b080ccf7c5c4e0431807ffee34277aa71f1990a4c4db0ea1f8e9b6b6c",
	"set-lcm-agent-mode.ps1":    "65ecb230069aac4ee65657694aef3839e133f03644b84f527c0bd6414b906520",
	"restore-lcm-mode.ps1":      "719ea4c50c2fa7f7d0826dc98fed465aee6c0bd2eeb5f1eae57c14f13b497cb4",
	"new-agent-certificate.ps1": "621ae07505a0147d5b3f926718f56f73a0bf61e149bfc5a8bd63b7aa9e5c0cf5",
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
