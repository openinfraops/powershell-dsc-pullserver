package dscpm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/names"
)

// CertProvider supplies node certificate identity for registration. It lets the
// client declare its certificate (thumbprint, subject, issuer, validity and
// public key) without importing certstore here.
type CertProvider interface {
	CertInfo() (CertInfo, error)
}

// errStatus is a non-2xx HTTP response. It is the common error type for all dscpm
// operations. The body is not kept: it is untrusted text that would end in the logs
// and in the reports.
type errStatus struct {
	op   string
	code int
}

func (e *errStatus) Error() string {
	return fmt.Sprintf("dscpm: %s: HTTP %d", e.op, e.code)
}

// newStatusError builds an errStatus from a response.
func newStatusError(op string, resp *http.Response) error {
	return &errStatus{op: op, code: resp.StatusCode}
}

// NewHTTPError builds a dscpm HTTP status error with the given status code. It lets
// callers and tests exercise retry/refusal paths.
func NewHTTPError(op string, code int) error { return &errStatus{op: op, code: code} }

// isHTTPError reports whether err is a dscpm HTTP status error.
func isHTTPError(err error) bool {
	var se *errStatus
	return errors.As(err, &se)
}

// statusCode returns the HTTP status of a dscpm error, or 0.
func statusCode(err error) int {
	var se *errStatus
	if errors.As(err, &se) {
		return se.code
	}
	return 0
}

// HTTPStatus returns the HTTP status code of a dscpm error, or 0 when err is not
// an HTTP status error (for example a network or TLS failure). It is the
// exported classifier used by the enrolment flow to decide whether a refused
// registration should be retried (401/403) or backed off (429/503).
func HTTPStatus(err error) int {
	return statusCode(err)
}

// Register performs an initial node registration (§3.9). agentID is the id the
// client generated (or was assigned on a prior attempt); registrationKey is the
// shared key used to sign the request. It returns the server-assigned agent id.
func (c *Client) Register(ctx context.Context, agentID string, req RegisterRequest, registrationKey []byte) (string, error) {
	if err := names.AgentID(agentID); err != nil {
		return "", err
	}
	sig := newSigner(registrationKey)
	body, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("dscpm: register: marshal: %w", err)
	}
	u := c.registerURL(nodesSegment(agentID))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("dscpm: register: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	auth, xmsDate := sig.Sign(nil, body)
	httpReq.Header.Set("Authorization", auth)
	httpReq.Header.Set("x-ms-date", xmsDate)

	resp, err := c.hc.Do(ctx, httpReq)
	if err != nil {
		return "", fmt.Errorf("dscpm: register: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", newStatusError("register", resp)
	}
	var out RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("dscpm: register: decode: %w", err)
	}
	return out.AgentId, nil
}
