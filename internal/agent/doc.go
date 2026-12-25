// Package agent contains every dsc-agent package.
//
// The packages under internal/agent and cmd/dsc-agent form the Windows DSC
// agent. They must never import a server package (internal/api, internal/dsc,
// internal/store, internal/web, internal/routes, internal/app, internal/auth,
// internal/service, internal/schema, internal/config) so that SQLite, SAML and
// web code stay out of the agent binary. This is enforced by
// internal/agent/boundary_test.go.
package agent
