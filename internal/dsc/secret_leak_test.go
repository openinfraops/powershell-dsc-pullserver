package dsc

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/auth"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// Secret values used by the F25 secret-leak regression tests. They must never
// appear in captured log output: the code paths that handle them (DSC
// registration, API-token auth) must not log the key/token itself.
const (
	secretRegKey   = "SECRET-registration-key-7f3c9a2b-4d5e-4f6a-8b1c-d0e1f2a3b4c5-donot-log"
	secretAPIToken = "SECRET-api-token-value-zzX99-AbCdEfGhIjKlMnOpQrStUvWxYz-donot-log"
)

// captureSlog installs a debug-level text slog handler and routes every rendered
// log line to the returned buffer via logs.SetTestWriter. It restores the
// previous logger, the slog default and the test writer on teardown, so the
// capture never leaks into later tests.
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	saved := logs.CurrentSlog()
	logs.SetupSlog("debug", "text")
	logs.SetTestWriter(buf)
	t.Cleanup(func() {
		logs.SetTestWriter(nil)
		logs.SetSlog(saved)
	})
	return buf
}

// TestSecretLeak_RegistrationKeyNotLogged is the F25 regression guard for the
// DSC registration path: the configured registration key (config.Current.
// DSCPullServer.RegistrationKey) is used to verify the request signature, and
// must never be written to the log. An invalid signature is sent so the
// [REGISTER][AUTH] failure line is emitted -- the test asserts the failure line
// IS captured (non-vacuous) and that the registration key is NOT in it.
func TestSecretLeak_RegistrationKeyNotLogged(t *testing.T) {
	database := setupDSCIntegrationDB(t)
	injectDSCShared(t, database, "sqlite", secretRegKey, true)

	buf := captureSlog(t)

	// Any non-matching signature reaches the signature check and is refused.
	body := []byte(`{"AgentInformation":{"NodeName":"leak-node","LCMVersion":"1.0"}}`)
	req := dscRegisterRequest(t, body, dscRegAgentID, nil)
	req.Header.Set("Authorization", "Shared invalid-signature-AAAAAAAAAAAAAAAA")
	rec := httptest.NewRecorder()
	RegisterHandler(database)(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for an invalid signature, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	out := buf.String()
	if strings.Contains(out, secretRegKey) {
		t.Fatalf("DSC registration key leaked into log output:\n%s", out)
	}
	if !strings.Contains(out, "invalid DSC registration signature") {
		t.Fatalf("expected the auth-failure log line to be captured, got:\n%s", out)
	}
}

// TestSecretLeak_APITokenNotLogged is the F25 regression guard for the API-token
// path: a token presented in the "Authorization: Token <token>" header is
// validated but must never be written to the log. An unknown token is sent so
// the middleware exercises the token branch and refuses it (401) without
// reaching the wrapped handler. The test asserts the presented API token never
// appears in the captured output.
func TestSecretLeak_APITokenNotLogged(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	// Without the table, the answer is a 503: the token could be a good one.
	testutil.MustExec(t, database, `CREATE TABLE IF NOT EXISTS user_api_tokens (id INTEGER PRIMARY KEY, user_id INTEGER, token_sha256 TEXT, is_active BOOLEAN, revoked_at TIMESTAMP, expires_at TIMESTAMP, last_used_at TIMESTAMP)`)

	buf := captureSlog(t)

	// next is a sentinel that fails the test if it is reached: an unknown token
	// must never pass the middleware.
	reached := false
	authmw := auth.JwtOrAPITokenAuthMiddleware(database)
	handler := authmw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil)
	req.Header.Set("Authorization", "Token "+secretAPIToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for an unknown API token, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if reached {
		t.Fatal("unknown API token must not reach the wrapped handler")
	}
	if strings.Contains(buf.String(), secretAPIToken) {
		t.Fatalf("API token leaked into log output:\n%s", buf.String())
	}
}

// TestSecretLeak_CertificateRotationNeutralizesCRLF is the F25 regression guard
// for log-line injection through a user-controlled field on the CertificateRotation
// path: the handler logs the raw node path segment (rawId) before any identity
// check. A hostile node that smuggles a CR/LF into the path must be neutralized
// (SanitizeLogMessage turns it into a space) so it can never forge an extra log
// line on the DSC log.
func TestSecretLeak_CertificateRotationNeutralizesCRLF(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	testutil.InjectShared(t, database, true)

	buf := captureSlog(t)

	// ExtractAgentId still recovers the GUID, so the handler reaches the "Start"
	// log line that echoes the raw node path segment (rawId). The injected marker
	// rides the same segment: if the CR/LF were not neutralized, it would be
	// rendered as a fresh log line.
	const agentID = "09b8df8d-2a1e-11ee-84b4-005056b8d6be"
	const rawID = "Nodes(AgentId='" + agentID + "')\r\n[FAKE] INJECTED-SENTINEL-xyz"

	body := `{"CertificateInformation":{"Thumbprint":"aabbccddeeff00112233445566778899aabbccdd"}}`
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation", strings.NewReader(body))
	req.SetPathValue("node", rawID)

	rec := httptest.NewRecorder()
	CertificateRotationHandler(store.NewNodeStore(database, ""), rec, req)

	out := buf.String()
	// The hostile marker IS present (the raw segment is echoed in the Start line),
	// so the assertion is non-vacuous...
	if !strings.Contains(out, "[FAKE] INJECTED-SENTINEL-xyz") {
		t.Fatalf("expected the raw node path to be echoed in the log (non-vacuous), got:\n%s", out)
	}
	// ...but never at the start of a fresh line: the CR/LF must have been
	// neutralized to spaces.
	if strings.Contains(out, "\n[FAKE]") || strings.Contains(out, "\r[FAKE]") {
		t.Fatalf("hostile CR/LF forged a new log line:\n%s", out)
	}
}
