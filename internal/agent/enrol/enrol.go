// Package enrol performs node registration against the pull server and reports
// the outcome so the CLI/service can transition the enrolment state (WP1,
// §7.2). It never hard-codes success: every outcome is derived from the
// server's answer.
package enrol

import (
	"context"
	"fmt"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/lcm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/names"
)

// Outcome classifies one registration attempt so the caller can decide the
// state transition.
type Outcome int

const (
	// OutcomeEnrolled means the server accepted the registration.
	OutcomeEnrolled Outcome = iota
	// OutcomeRefused means the server explicitly refused (401/403, e.g. deny
	// mode or a closed re-registration window); retry slowly (§7.2).
	OutcomeRefused
	// OutcomePending means the server has nothing for the node yet (404/204).
	OutcomePending
	// OutcomeBackoff means the server asked us to back off (429/503).
	OutcomeBackoff
	// OutcomeFailed means the attempt failed for another reason (network,
	// malformed answer, no certificate, invalid id).
	OutcomeFailed
)

func (o Outcome) String() string {
	switch o {
	case OutcomeEnrolled:
		return "enrolled"
	case OutcomeRefused:
		return "refused"
	case OutcomePending:
		return "pending"
	case OutcomeBackoff:
		return "backoff"
	default:
		return "failed"
	}
}

// Result is the outcome of a single registration attempt.
type Result struct {
	AgentID string
	Outcome Outcome
}

// Registrar registers a node. It is satisfied by *dscpm.Client.
type Registrar interface {
	Register(ctx context.Context, agentID string, req dscpm.RegisterRequest, registrationKey []byte) (string, error)
}

// LCMReader reads the node's LCM settings (for the AgentId, NodeName and the
// real LCM version). It is satisfied by the platform lcm.Manager.
type LCMReader interface {
	Read(ctx context.Context) (lcm.Settings, error)
}

// CertSource supplies the node certificate identity for registration. It is
// satisfied by the certificate store (adapted in cli).
type CertSource interface {
	CertInfo() (dscpm.CertInfo, error)
}

// Flow registers a node. All dependencies are interfaces so the logic is
// testable without a server, a certificate or PowerShell.
type Flow struct {
	Registrar Registrar
	LCM       LCMReader
	Certs     CertSource
	Hostname  func() string
	AgentVers string
}

// Register builds the registration payload exactly as the LCM would (WP4) and
// attempts registration. The agent id is the LCM's AgentId, never newly
// generated (§5). ConfigurationNames is empty: the agent does not declare
// bindings; the server decides them. No secret reaches config, state, logs or
// arguments from this function.
func (f *Flow) Register(ctx context.Context, registrationKey []byte) (Result, error) {
	s, err := f.LCM.Read(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("enrol: read LCM settings: %w", err)
	}
	agentID := s.AgentId
	if agentID == "" {
		return Result{}, fmt.Errorf("enrol: LCM reports no AgentId; run `dsc-agent lcm show`")
	}
	if err := names.AgentID(agentID); err != nil {
		return Result{}, fmt.Errorf("enrol: LCM AgentId is not a valid GUID: %w", err)
	}
	cert, err := f.Certs.CertInfo()
	if err != nil {
		return Result{}, fmt.Errorf("enrol: read certificate: %w", err)
	}
	nodeName := s.NodeName
	if nodeName == "" && f.Hostname != nil {
		nodeName = f.Hostname()
	}
	req := dscpm.RegisterRequest{
		AgentInformation: dscpm.AgentInfo{
			NodeName:   nodeName,
			LCMVersion: s.LCMVersion,
		},
		RegistrationInformation: dscpm.RegistrationInfo{
			RegistrationMessageType: "ConfigurationRepository",
			CertificateInformation:  cert,
		},
	}
	assigned, err := f.Registrar.Register(ctx, agentID, req, registrationKey)
	if err != nil {
		return Result{Outcome: classify(err)}, fmt.Errorf("enrol: register: %w", err)
	}
	if assigned == "" {
		assigned = agentID
	}
	return Result{AgentID: assigned, Outcome: OutcomeEnrolled}, nil
}

// classify maps a registration error to an Outcome without assuming success.
func classify(err error) Outcome {
	switch dscpm.HTTPStatus(err) {
	case http.StatusUnauthorized, http.StatusForbidden:
		return OutcomeRefused
	case http.StatusNotFound:
		return OutcomePending
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return OutcomeBackoff
	default:
		return OutcomeFailed
	}
}
