// Package version holds the dsc-agent build version and commit.
//
// The values are overridden at build time with:
//
//	go build -ldflags "-X .../internal/agent/version.Version=x.y.z \
//	                   -X .../internal/agent/version.Commit=<sha>"
//
// giving a version string of the form "agent-v0.1.0 (commit <sha>)".
package version

import "fmt"

// Build-time overridable values. The defaults identify a local/dev build so
// that a release can never be mistaken for a real one.
var (
	Version = "dev"
	Commit  = "none"
)

// Short returns a compact version string suitable for logs, status and the
// User-Agent header.
func Short() string {
	return fmt.Sprintf("agent-v%s (commit %s)", Version, Commit)
}
