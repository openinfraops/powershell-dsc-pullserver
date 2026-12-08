//go:build tools

// This file keeps build-time-only tooling pinned in the module so their exact
// versions and checksums are recorded in go.mod / go.sum and resolved through
// the repository-controlled dependency graph, instead of being fetched at
// release time with the mutable @latest selector. goversioninfo generates the
// Windows resource (.syso) file during the release build, so unpinned or
// tampered tool code would run with the release job's permissions.
package tools

import (
	_ "github.com/josephspurrier/goversioninfo/cmd/goversioninfo"
)
