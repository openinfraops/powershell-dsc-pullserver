package service

import (
	"regexp"
	"strings"
)

// nodeNameRe bounds the accepted node-name charset and length. A node name is
// used as a filesystem path component and handed to the DSC compiler, so it must
// be ASCII [A-Za-z0-9._-], start and end alphanumeric, be at most 63 characters,
// and contain no path-traversal sequence. This is the SINGLE source of truth:
//
//   - the per-node defence-in-depth check in Compile-Configurations.ps1 uses the
//     exact same expression (see powershell/DSCConfigurationRepo/scripts/…),
//   - the compile node selection in internal/store filters the context list on it,
//   - the registration validator in internal/dsc delegates to it.
//
// Keep all three in sync with this regex. Note the regex intentionally allows a
// single-character name (bare alternation) and requires a trailing alphanumeric,
// so a name like "node." or "-node-" is refused even though its characters are
// otherwise in the allowed set.
var nodeNameRe = regexp.MustCompile(`^(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]{0,61}[A-Za-z0-9])$`)

// ValidNodeName reports whether a node name is safe to pass to the compiler and to
// use as a filesystem path component. It matches the allowed character set,
// bounds the length to 63 characters, and rejects a traversal sequence (`..`).
func ValidNodeName(s string) bool {
	return nodeNameRe.MatchString(s) && !strings.Contains(s, "..")
}
