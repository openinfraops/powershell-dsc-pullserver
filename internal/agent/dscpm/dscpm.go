// Package dscpm is the MS-DSCPM client: Register, GetDscAction,
// ConfigurationContent, ModuleContent, SendReport, CertificateRotation, request
// signing and response validation (WP4).
package dscpm

import (
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/netclient"
)

// Client is a stateful MS-DSCPM client bound to one pull server. All requests
// go through a *netclient.Client, so TLS 1.2 minimum, mTLS, proxy, timeouts,
// size limits and retries are inherited.
type Client struct {
	hc   *netclient.Client
	base string // base URL, e.g. https://pull.example.com/PSDSCPullServer.svc
	// space, when set, is asked before the body of a MOF or module is read.
	space func(contentLength int64) error
	// rotation: see RotationRequested.
	rotation atomic.Bool
}

// SetSpaceCheck sets the function called with the announced size (-1 when there is
// none) before the body of a MOF or of a module is read. An error stops the download.
func (c *Client) SetSpaceCheck(fn func(contentLength int64) error) { c.space = fn }

// checkSpace runs the space check, if any.
func (c *Client) checkSpace(contentLength int64) error {
	if c.space == nil {
		return nil
	}
	return c.space(contentLength)
}

// New returns a Client talking to the given base URL (no trailing slash).
func New(hc *netclient.Client, base string) *Client {
	return &Client{hc: hc, base: trimSlash(base)}
}

// trimSlash removes trailing slashes so URL joining is predictable.
func trimSlash(s string) string {
	for len(s) > 1 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

// joinURL joins the base with path segments, escaping each segment. Parens and
// single quotes (part of the Nodes(AgentId='...') / Modules(...) wire form) are
// left unescaped so the server's route matcher sees the expected segment, while
// any genuinely unsafe character is percent-encoded.
func (c *Client) joinURL(segments ...string) string {
	out := c.base
	for _, s := range segments {
		out += "/" + escapeSegment(s)
	}
	return out
}

// escapeSegment percent-encodes a path segment while preserving the MS-DSCPM
// structural characters: ( ) ' , and space are left as-is.
func escapeSegment(s string) string {
	escaped := url.PathEscape(s)
	// url.PathEscape encodes ' as %27 and space as %20; MS-DSCPM segments use
	// single quotes and commas literally. Re-decode just those to keep the wire
	// form readable and stable across servers that differ in escaping.
	repl := strings.NewReplacer("%27", "'", "%20", " ", "%2C", ",", "%28", "(", "%29", ")")
	return repl.Replace(escaped)
}

// nodesSegment wraps an agent id in the MS-DSCPM Nodes(AgentId='...') form.
func nodesSegment(agentID string) string {
	return fmt.Sprintf("Nodes(AgentId='%s')", agentID)
}

// modulesSegment wraps a module name/version in Modules(ModuleName='...',
// ModuleVersion='...') form.
func modulesSegment(name, version string) string {
	return fmt.Sprintf("Modules(ModuleName='%s',ModuleVersion='%s')", name, version)
}

// configSegment wraps a configuration name in Configurations(ConfigurationName='...') form.
func configSegment(name string) string {
	return fmt.Sprintf("Configurations(ConfigurationName='%s')", name)
}

// registerURL returns the registration URL at service root for an agent segment.
func (c *Client) registerURL(agentSegment string) string {
	return c.joinURL(agentSegment)
}

// getdscActionURL returns the GetDscAction URL for an agent segment.
func (c *Client) getdscActionURL(agentSegment string) string {
	return c.joinURL(agentSegment, "GetDscAction")
}

// configURL returns the ConfigurationContent URL for an agent + config segment.
func (c *Client) configURL(agentSegment, configSeg string) string {
	return c.joinURL(agentSegment, configSeg, "ConfigurationContent")
}

// moduleURL returns the ModuleContent URL for a module segment.
func (c *Client) moduleURL(moduleSeg string) string {
	return c.joinURL(moduleSeg, "ModuleContent")
}

// reportURL returns the SendReport URL for an agent segment.
func (c *Client) reportURL(agentSegment string) string {
	return c.joinURL(agentSegment, "SendReport")
}

// rotationURL returns the CertificateRotation URL for an agent segment.
func (c *Client) rotationURL(agentSegment string) string {
	return c.joinURL(agentSegment, "CertificateRotation")
}

// reportsSegment wraps a job id in the MS-DSCPM Reports(JobId='...') form.
func reportsSegment(jobID string) string {
	return fmt.Sprintf("Reports(JobId='%s')", jobID)
}

// reportsURL returns the GetReports URL for an agent + job id.
func (c *Client) reportsURL(agentSegment, jobID string) string {
	return c.joinURL(agentSegment, reportsSegment(jobID))
}
