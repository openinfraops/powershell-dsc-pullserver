package dsc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// TestRegisterHandler_CannotSetEnvironmentTag verifies that a node cannot
// self-assign its tags at registration (F1): the Tags field of the registration
// body is ignored, so a node registering with environment=prod does not end up
// tagged prod.
func TestRegisterHandler_CannotSetEnvironmentTag(t *testing.T) {
	database := testutil.SetupAgentsDB(t)
	for _, s := range []string{
		`CREATE TABLE agent_configurations (agent_id TEXT, configuration_name TEXT)`,
		`CREATE TABLE agent_tags (
			agent_id TEXT NOT NULL,
			tag_key TEXT NOT NULL,
			tag_value TEXT NOT NULL,
			PRIMARY KEY (agent_id, tag_key, tag_value)
		)`,
	} {
		if _, err := database.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	testutil.InjectShared(t, database, false)
	config.Current.Database.Driver = "sqlite"
	const regKey = "test-registration-key"
	config.Current.DSCPullServer.RegistrationKey = regKey

	const agentID = "11111111-2222-3333-4444-555555555555"
	// The body contains a Tags field (environment=prod) that a node could try to
	// send to self-assign its environment.
	body := []byte(`{
		"AgentInformation":{"NodeName":"node-prod","LCMVersion":"2.0"},
		"RegistrationInformation":{"RegistrationMessageType":"Initial","CertificateInformation":{"Thumbprint":"aabbccddeeff00112233445566778899aabbccdd","Subject":"subj","Issuer":"iss","NotBefore":"2026-01-01T00:00:00Z","NotAfter":"2031-01-01T00:00:00Z"}},
		"Tags":[{"key":"environment","value":"prod"}]
	}`)
	const xmsDate = "2026-11-27T00:00:00Z"
	sig := dscRegistrationSignature(body, xmsDate, regKey)

	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')", strings.NewReader(string(body)))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.Header.Set("x-ms-date", xmsDate)
	req.Header.Set("Authorization", "Shared "+sig)

	rec := httptest.NewRecorder()
	RegisterHandler(database)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	// The node is registered...
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ?`, agentID).Scan(&n); err != nil {
		t.Fatalf("count agents: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected agent %s to be registered", agentID)
	}
	// ...but no environment=prod tag must have been set by the node.
	if err := database.QueryRow(`SELECT COUNT(*) FROM agent_tags WHERE tag_key='environment' AND tag_value='prod'`).Scan(&n); err != nil {
		t.Fatalf("count agent tags: %v", err)
	}
	if n != 0 {
		t.Fatalf("node assigned itself environment=prod at registration (%d rows)", n)
	}
}

// dscRegistrationSignature computes the DSC registration body signature used by
// the DSC registration tests.
func dscRegistrationSignature(body []byte, xmsDate, key string) string {
	h := sha256.Sum256(body)
	bodyHash := base64.StdEncoding.EncodeToString(h[:])
	stringToSign := bodyHash + "\n" + xmsDate
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
