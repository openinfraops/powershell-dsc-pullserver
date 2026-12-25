// Package names validates the identifiers the agent places into request targets
// (URLs) and file paths. It is the single source of truth for the allowed shapes,
// so no unvalidated server-supplied text can reach a URL segment or a filesystem
// path (review S3, S7 and task T1/T5).
package names

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

// maxComponentLen bounds any single identifier (configuration, module names).
const maxComponentLen = 128

// Error is a typed validation error carrying the field that failed and a reason.
// It is the error returned by every validator so callers can distinguish a
// validation failure from a transport or protocol error.
type Error struct {
	Field  string
	Reason string
}

func (e *Error) Error() string {
	if e.Field == "" {
		return "names: " + e.Reason
	}
	return fmt.Sprintf("names: invalid %s: %s", e.Field, e.Reason)
}

// Validate reports whether a set of named values is acceptable; it returns the
// first failure. It is a convenience for validating an entire request's
// identifiers in one call.
func Validate(values map[string]string) error {
	for field, fn := range map[string]func(string) error{
		"agent id":           AgentID,
		"configuration name": ConfigName,
		"module name":        ModuleName,
		"module version":     ModuleVersion,
		"checksum":           Checksum,
		"job id":             JobID,
	} {
		if v, ok := values[field]; ok {
			if err := fn(v); err != nil {
				return err
			}
		}
	}
	return nil
}

var (
	// agentIDRe matches the LCM's AgentId, which DSC always renders as a GUID.
	agentIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// configRe matches a configuration name: alphanumerics, dot, underscore,
	// hyphen, up to 128 characters.
	configRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	// moduleRe matches a module name (same character set as a configuration).
	moduleRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	// versionRe matches a module version (e.g. 1.0, 2.0.0, 1.2.3.4).
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// jobIDRe matches the agent-generated run job id (a GUID).
	jobIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// AgentID validates the LCM's AgentId (a GUID). The agent must reuse the LCM's
// existing AgentId so the server sees a re-registration of the same node record.
func AgentID(s string) error {
	if !agentIDRe.MatchString(s) {
		return &Error{Field: "agent id", Reason: "must be a GUID (8-4-4-4-12 hex)"}
	}
	return nil
}

// ConfigName validates a configuration name: the allowed character set, a sane
// length, no trailing dot, no reserved Windows device name, and not a bare "." or
// ".." (which would resolve to a parent directory in a path).
func ConfigName(s string) error {
	if !configRe.MatchString(s) {
		return &Error{Field: "configuration name", Reason: "must match ^[A-Za-z0-9._-]{1,128}$"}
	}
	if s == "." || s == ".." {
		return &Error{Field: "configuration name", Reason: "must not be a relative path component"}
	}
	if strings.HasSuffix(s, ".") {
		return &Error{Field: "configuration name", Reason: "must not end in a dot"}
	}
	if IsReservedDeviceName(s) {
		return &Error{Field: "configuration name", Reason: "is a reserved Windows device name"}
	}
	return nil
}

// ModuleName validates a module name. It is the same character set and length as
// a configuration name; the module name becomes a top-level directory under the
// PowerShell module path, so it must not be a relative path component or a
// reserved Windows device name.
func ModuleName(s string) error {
	if !moduleRe.MatchString(s) {
		return &Error{Field: "module name", Reason: "must match ^[A-Za-z0-9._-]{1,128}$"}
	}
	if s == "." || s == ".." {
		return &Error{Field: "module name", Reason: "must not be a relative path component"}
	}
	if strings.HasSuffix(s, ".") {
		return &Error{Field: "module name", Reason: "must not end in a dot"}
	}
	if IsReservedDeviceName(s) {
		return &Error{Field: "module name", Reason: "is a reserved Windows device name"}
	}
	return nil
}

// ModuleVersion validates a module version string.
func ModuleVersion(s string) error {
	if !versionRe.MatchString(s) {
		return &Error{Field: "module version", Reason: "must match ^[A-Za-z0-9._-]{1,64}$"}
	}
	if s == "." || s == ".." || strings.HasSuffix(s, ".") {
		return &Error{Field: "module version", Reason: "is not a valid version"}
	}
	return nil
}

// Checksum validates a checksum. It accepts base16 (hex, the canonical encoding)
// or base64 (which the server may use for legacy module rows). The value is never
// interpolated into an unescaped context, but we still reject junk so a hostile
// digest cannot slip through.
func Checksum(s string) error {
	if len(s) == 0 || len(s) > 256 {
		return &Error{Field: "checksum", Reason: "must be a base16 or base64 digest"}
	}
	if isHex(s) {
		return nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if _, err := enc.DecodeString(s); err == nil {
			return nil
		}
	}
	return &Error{Field: "checksum", Reason: "must be a base16 or base64 digest"}
}

// isHex reports whether s is entirely hexadecimal digits (case-insensitive).
func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// JobID validates an agent-generated run job id (a GUID).
func JobID(s string) error {
	if !jobIDRe.MatchString(s) {
		return &Error{Field: "job id", Reason: "must be a GUID (8-4-4-4-12 hex)"}
	}
	return nil
}

// reservedNames are the Windows reserved device names (without extension), which
// must not be used as a file or directory name.
var reservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
	"com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
	"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// IsReservedDeviceName reports whether base is a reserved Windows device name
// (case-insensitive), e.g. CON, NUL, COM1. A reserved name cannot be used as a
// file or directory.
func IsReservedDeviceName(base string) bool {
	base = strings.ToLower(base)
	// A trailing dot or spaces is stripped by the filesystem before the reserved
	// name check; strip them here too so "con." and "con " are caught.
	base = strings.TrimRight(base, ". ")
	return reservedNames[base]
}
