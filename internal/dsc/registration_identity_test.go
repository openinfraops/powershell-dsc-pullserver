package dsc_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/api"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// These tests follow a registration up to what the node can download with it, on
// the production database and with client certificates required.

const (
	victimID   = "aaaaaaaa-0000-0000-0000-000000000001"
	intruderID = "bbbbbbbb-0000-0000-0000-000000000002"
)

// machine is a client with its own certificate.
type machine struct {
	t    *testing.T
	db   *sql.DB
	cert *x509.Certificate
}

func (m machine) do(method, resource, config, body string, handler http.HandlerFunc) *httptest.ResponseRecorder {
	m.t.Helper()
	req := testutil.NewRegisterRequest(m.t, resource, []byte(body), "test-registration-key")
	req.Method = method
	node := "Nodes(AgentId='" + resource + "')"
	req.SetPathValue("node", node)
	req.SetPathValue("id", node)
	req.SetPathValue("config", "Configurations(ConfigurationName='"+config+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{m.cert}}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func (m machine) register(agentID, nodeName string) int {
	m.t.Helper()
	body := fmt.Sprintf(`{"AgentInformation":{"NodeName":%q,"LCMVersion":"2.0"},"RegistrationInformation":{"RegistrationMessageType":"ConfigurationRepository"}}`, nodeName)
	return m.do(http.MethodPut, agentID, "", body, dsc.RegisterHandler(m.db)).Code
}

func (m machine) download(agentID, config string) int {
	m.t.Helper()
	return m.do(http.MethodGet, agentID, config, "", func(w http.ResponseWriter, r *http.Request) {
		dsc.ConfigurationContentHandler(store.NewNodeStore(m.db, ""), w, r)
	}).Code
}

func (m machine) action(agentID string) int {
	m.t.Helper()
	return m.do(http.MethodPost, agentID, "", `{"ClientStatus":[{"Checksum":"","ConfigurationName":"","ChecksumAlgorithm":"SHA-256"}]}`, func(w http.ResponseWriter, r *http.Request) {
		dsc.GetDscActionNodeHandlerWithId(store.NewNodeStore(m.db, ""), w, r, agentID)
	}).Code
}

func (m machine) report(agentID, status string) int {
	m.t.Helper()
	body := fmt.Sprintf(`{"JobId":"job-%s","OperationType":"Consistency","Status":%q,"ReportFormatVersion":"2.0","StatusData":["{\"MetaData\":\"Author: x\",\"CurrentChecksum\":\"AA\"}"]}`, m.t.Name(), status)
	return m.do(http.MethodPost, agentID, "", body, dsc.SendReportHandler(m.db)).Code
}

// identityLab returns the database with DC01 registered, persistent and served,
// the machine that owns it, and an intruder that only holds the registration key.
func identityLab(t *testing.T) (db *sql.DB, victim, intruder machine) {
	t.Helper()
	db = testutil.SetupReregServerDB(t)
	config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
	testutil.MustExec(t, db, `UPDATE dsc_settings SET default_persistent = 1, ephemeral_reregistration_mode = 'approval' WHERE id = 1`)
	for _, name := range []string{"dc01", "ws01"} {
		testutil.MustExec(t, db, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file, mof_sha256) VALUES (?, ?, 'test', ?, ?)`, name, name, []byte("mof "+name), store.MofSHA256([]byte("mof "+name)))
	}
	victim = machine{t, db, testutil.GenDSCClientCert(t)}
	intruder = machine{t, db, testutil.GenDSCClientCert(t)}
	if code := victim.register(victimID, "DC01"); code != http.StatusOK {
		t.Fatalf("setup: register DC01 = %d", code)
	}
	if code := victim.download(victimID, "DC01"); code != http.StatusOK {
		t.Fatalf("setup: download by DC01 = %d", code)
	}
	return db, victim, intruder
}

func assertUntouched(t *testing.T, victim, intruder machine) {
	t.Helper()
	if code := victim.download(victimID, "DC01"); code != http.StatusOK {
		t.Errorf("the node lost its configuration: %d", code)
	}
	for _, id := range []string{victimID, intruderID} {
		if code := intruder.download(id, "DC01"); code == http.StatusOK {
			t.Errorf("the intruder downloaded the configuration as %s", id)
		}
	}
}

func setPersistent(t *testing.T, db *sql.DB, persistent int, mode string) {
	t.Helper()
	testutil.MustExec(t, db, `UPDATE agents SET persistent = ? WHERE agent_id = ?`, persistent, victimID)
	testutil.MustExec(t, db, `UPDATE dsc_settings SET reregistration_mode = ? WHERE id = 1`, mode)
}

// TestRegistration_PreEnrolledNameGivesNoAccessToAnotherNode presents the id of a
// protected node with the name of a pre-enrolled one.
func TestRegistration_PreEnrolledNameGivesNoAccessToAnotherNode(t *testing.T) {
	db, victim, intruder := identityLab(t)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-new', 'NEW01', 'waiting_for_registration')`)
	if code := intruder.register(victimID, "NEW01"); code != http.StatusForbidden {
		t.Errorf("registration = %d, want 403", code)
	}
	assertUntouched(t, victim, intruder)

	// The pre-enrolled machine itself still enrols.
	if code := intruder.register(intruderID, "NEW01"); code != http.StatusOK {
		t.Errorf("pre-enrolled registration = %d, want 200", code)
	}
}

// TestRegistration_NameOfALiveNodeIsRefused claims the name of a protected node
// with a new id, or by renaming another node, whatever the case of the name.
func TestRegistration_NameOfALiveNodeIsRefused(t *testing.T) {
	_, victim, intruder := identityLab(t)
	for _, name := range []string{"DC01", "dc01"} {
		if code := intruder.register(intruderID, name); code != http.StatusForbidden {
			t.Errorf("registration as %s = %d, want 403", name, code)
		}
	}
	if code := intruder.register(intruderID, "WS01"); code != http.StatusOK {
		t.Fatalf("registration as WS01 = %d", code)
	}
	if code := intruder.register(intruderID, "DC01"); code != http.StatusForbidden {
		t.Errorf("rename to DC01 = %d, want 403", code)
	}
	assertUntouched(t, victim, intruder)
}

// TestRegistration_PermissiveModeKeepsNodesApart: even in allow mode, a node that
// presents the name of another one, or of a pre-enrolled one, stays itself.
func TestRegistration_PermissiveModeKeepsNodesApart(t *testing.T) {
	db, victim, other := identityLab(t)
	testutil.MustExec(t, db, `UPDATE dsc_settings SET reregistration_mode = 'allow' WHERE id = 1`)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-new', 'NEW01', 'waiting_for_registration')`)
	testutil.MustExec(t, db, `INSERT INTO agent_tags (agent_id, tag_key, tag_value) VALUES ('TEMP-new', 'env', 'prod')`)
	if code := other.register(intruderID, "WS01"); code != http.StatusOK {
		t.Fatalf("registration as WS01 = %d", code)
	}
	if code := other.register(intruderID, "DC01"); code != http.StatusForbidden {
		t.Errorf("rename to DC01 = %d, want 403", code)
	}
	if code := other.register(intruderID, "NEW01"); code != http.StatusOK {
		t.Errorf("rename to NEW01 = %d, want 200", code)
	}
	var tags int
	if err := db.QueryRow(`SELECT COUNT(*) FROM agent_tags WHERE agent_id = ?`, intruderID).Scan(&tags); err != nil || tags != 0 {
		t.Errorf("the node inherited %d tag(s) of the pre-enrolled entry (err=%v)", tags, err)
	}
	assertUntouched(t, victim, other)
}

// TestRegistration_ApprovalChangesNothingBeforeApproval checks the approval mode
// for the same id and for a new one, on persistent and ephemeral nodes.
func TestRegistration_ApprovalChangesNothingBeforeApproval(t *testing.T) {
	for _, persistent := range []int{0, 1} {
		for _, id := range []string{victimID, intruderID} {
			t.Run(fmt.Sprintf("persistent=%d/%s", persistent, id[:4]), func(t *testing.T) {
				db, victim, intruder := identityLab(t)
				setPersistent(t, db, persistent, "approval")
				if code := intruder.register(id, "DC01"); code != http.StatusOK {
					t.Fatalf("registration = %d, want 200", code)
				}
				assertUntouched(t, victim, intruder)
				intruder.report(id, "Success")
				if code := intruder.action(id); code == http.StatusOK {
					t.Error("GetDscAction answered the intruder")
				}
				assertUntouched(t, victim, intruder)

				if code := approve(t, db, victimID, ""); code != http.StatusOK {
					t.Fatalf("approval = %d", code)
				}
				if code := intruder.download(id, "DC01"); code != http.StatusOK {
					t.Errorf("the approved machine cannot download: %d", code)
				}
				if code := victim.download(victimID, "DC01"); code == http.StatusOK {
					t.Error("the replaced certificate still works")
				}
				var got int
				if err := db.QueryRow(`SELECT persistent FROM agents WHERE agent_id = ?`, id).Scan(&got); err != nil || got != persistent {
					t.Errorf("persistent = %d (err=%v), want %d", got, err, persistent)
				}
			})
		}
	}
}

func approve(t *testing.T, db *sql.DB, agentID, thumbprint string) int {
	t.Helper()
	return adminPost(t, db, agentID, `{"certificate_thumbprint":"`+thumbprint+`"}`, api.ApproveReregistrationHandler(db)).Code
}

func adminPost(t *testing.T, db *sql.DB, agentID, body string, handler http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	var token string
	if n := testutil.CountAuditRows(t, db, "login"); n >= 0 {
		token = testutil.SeedAPIToken(t, db, "admin")
	}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.SetPathValue("id", agentID)
	req.Header.Set("Authorization", "Token "+token)
	req = req.WithContext(context.WithValue(req.Context(), "userId", "admin@example.com"))
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

// TestRegistration_ApprovalNamesTheCertificate refuses to approve a request that
// changed since the administrator read it.
func TestRegistration_ApprovalNamesTheCertificate(t *testing.T) {
	db, victim, intruder := identityLab(t)
	setPersistent(t, db, 1, "approval")
	intruder.register(victimID, "DC01")
	if code := approve(t, db, victimID, "0123"); code != http.StatusConflict {
		t.Fatalf("approval of another certificate = %d, want 409", code)
	}
	assertUntouched(t, victim, intruder)
}

func TestRegistration_RejectedRequestIsForgotten(t *testing.T) {
	db, victim, intruder := identityLab(t)
	setPersistent(t, db, 1, "approval")
	intruder.register(victimID, "DC01")
	if rec := adminPost(t, db, victimID, "", api.RejectReregistrationHandler(db)); rec.Code != http.StatusOK {
		t.Fatalf("reject = %d (%s)", rec.Code, rec.Body.String())
	}
	if p, err := store.GetPendingReregistration(db, victimID); err != nil || p != nil {
		t.Fatalf("request still recorded: %v (err=%v)", p, err)
	}
	assertUntouched(t, victim, intruder)
}

// TestRegistration_NodeOnHoldFromAnEarlierVersion: a database upgraded while a node
// was in state pending_reregistration serves it nothing until approval.
func TestRegistration_NodeOnHoldFromAnEarlierVersion(t *testing.T) {
	db, node, _ := identityLab(t)
	testutil.MustExec(t, db, `UPDATE agents SET state = 'pending_reregistration' WHERE agent_id = ?`, victimID)
	hold := func(step string) {
		t.Helper()
		if node.download(victimID, "DC01") == http.StatusOK || node.action(victimID) == http.StatusOK {
			t.Errorf("%s: the node is served before approval", step)
		}
	}
	hold("initial")
	node.report(victimID, "Success")
	hold("after a report")
	var id int64
	if err := db.QueryRow(`SELECT id FROM configuration_model WHERE name = 'dc01'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	testutil.MustExec(t, db, `INSERT INTO configuration_model (name, original_name, uploaded_by, mof_file) VALUES ('dc01-old', 'dc01', 'test', 'old')`)
	testutil.MustExec(t, db, `UPDATE agent_configurations SET configuration_name = 'dc01' WHERE agent_id = ?`, victimID)
	if err := store.RevertConfigurationModel(db, "sqlite", "dc01", id, id+2); err != nil {
		t.Fatal(err)
	}
	hold("after a publication")
	if code := approve(t, db, victimID, ""); code != http.StatusOK {
		t.Fatalf("approval = %d", code)
	}
	if code := node.download(victimID, "dc01"); code != http.StatusOK {
		t.Errorf("after approval = %d, want 200", code)
	}
}

// TestAgentList_ShowsThePendingRequest checks what the console relies on.
func TestAgentList_ShowsThePendingRequest(t *testing.T) {
	db, _, intruder := identityLab(t)
	setPersistent(t, db, 1, "approval")
	intruder.register(victimID, "DC01")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil)
	api.GetAgentsHandler(db)(rec, req)
	var agents []struct {
		AgentID string `json:"agent_id"`
		Pending *struct {
			Thumbprint string `json:"certificate_thumbprint"`
		} `json:"pending_reregistration"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &agents); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	if len(agents) != 1 || agents[0].Pending == nil || agents[0].Pending.Thumbprint == "" {
		t.Fatalf("pending request not listed: %s", rec.Body.String())
	}
}

// TestRegistration_UnreadablePolicyChangesNothing makes the state of the node
// unreadable while the rest of the registration still works.
func TestRegistration_UnreadablePolicyChangesNothing(t *testing.T) {
	for _, mode := range []string{"deny", "approval", "proof", "window"} {
		for name, id := range map[string]string{"same id": victimID, "same name": intruderID} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				db, victim, intruder := identityLab(t)
				setPersistent(t, db, 1, mode)
				testutil.MustExec(t, db, `ALTER TABLE agents RENAME COLUMN reregistration_window_until TO unreadable`)
				if code := intruder.register(id, "DC01"); code != http.StatusInternalServerError {
					t.Errorf("registration = %d, want 500", code)
				}
				testutil.MustExec(t, db, `ALTER TABLE agents RENAME COLUMN unreadable TO reregistration_window_until`)
				assertUntouched(t, victim, intruder)

				// The node itself registers again once the database answers.
				if mode != "window" {
					if code := victim.register(victimID, "DC01"); code != http.StatusOK {
						t.Errorf("registration of the node = %d, want 200", code)
					}
				}
			})
		}
	}
}

// TestRegistration_UnsetPersistenceIsEphemeral covers a row without a value in
// persistent, which SQLite allows.
func TestRegistration_UnsetPersistenceIsEphemeral(t *testing.T) {
	db, victim, intruder := identityLab(t)
	testutil.MustExec(t, db, `UPDATE agents SET persistent = NULL WHERE agent_id = ?`, victimID)
	testutil.MustExec(t, db, `UPDATE dsc_settings SET ephemeral_reregistration_mode = 'deny' WHERE id = 1`)
	if code := intruder.register(victimID, "DC01"); code != http.StatusForbidden {
		t.Errorf("registration = %d, want 403", code)
	}
	assertUntouched(t, victim, intruder)
}

// internal_dsc_id follows the node when its agent_id changes: at the registration of a
// pre-enrolled node, even with another case of its name, then at an approved registration with another id. The API gives it
// at each step.
func TestRegistration_InternalIDNeverChanges(t *testing.T) {
	db, _, first := identityLab(t)
	admin := testutil.SeedAPIToken(t, db, "admin")
	ask := func(method, path, id, body string, handler http.HandlerFunc) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.SetPathValue("id", id)
		req.Header.Set("Authorization", "Token "+admin)
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	type node struct {
		AgentID  string `json:"agent_id"`
		Internal string `json:"internal_dsc_id"`
	}
	check := func(when, agentID, name, want string) {
		t.Helper()
		var one node
		if err := json.Unmarshal([]byte(ask("GET", "/api/v1/agents/"+agentID, agentID, "", api.AgentByIdAPIHandler(store.NewNodeStore(db, "sqlite")))), &one); err != nil {
			t.Fatal(err)
		}
		var list []node
		if err := json.Unmarshal([]byte(ask("GET", "/api/v1/agents?node_name="+name, "", "", api.GetAgentsHandler(db))), &list); err != nil {
			t.Fatal(err)
		}
		if one.AgentID != agentID || one.Internal != want || len(list) != 1 || list[0] != one {
			t.Errorf("%s: node %+v, list %+v, want internal_dsc_id %s", when, one, list, want)
		}
	}

	var enrolled node
	if err := json.Unmarshal([]byte(ask("POST", "/api/v1/agents/preenroll", "", `{"node_name":"new01"}`, api.PreEnrollAgentHandler(db))), &enrolled); err != nil {
		t.Fatal(err)
	}
	if enrolled.Internal == "" {
		t.Fatal("the pre-enrolment gives no internal_dsc_id")
	}
	check("pre-enrolled", enrolled.AgentID, "new01", enrolled.Internal)

	if code := first.register(intruderID, "NEW01"); code != http.StatusOK {
		t.Fatalf("registration = %d", code)
	}
	check("registered", intruderID, "NEW01", enrolled.Internal)

	testutil.MustExec(t, db, `UPDATE agents SET persistent = 1 WHERE agent_id = ?`, intruderID)
	testutil.MustExec(t, db, `UPDATE dsc_settings SET reregistration_mode = 'approval' WHERE id = 1`)
	const newID = "cccccccc-0000-0000-0000-000000000003"
	if code := (machine{t, db, testutil.GenDSCClientCert(t)}).register(newID, "NEW01"); code != http.StatusOK {
		t.Fatalf("second registration = %d", code)
	}
	ask("POST", "/api/v1/agents/"+intruderID+"/approve-reregistration", intruderID, "", api.ApproveReregistrationHandler(db))
	check("registered again with another id", newID, "NEW01", enrolled.Internal)
}

// With a live node of the same name, the re-registration policy applies, unless the
// pre-enrolment has the very same name.
func TestRegistration_PreEnrolmentAndLiveNode(t *testing.T) {
	const newID = "cccccccc-0000-0000-0000-000000000003"
	for _, c := range []struct {
		enrolled, presented string
		trashed             bool // the live node is in the trash
		want                int
	}{
		{"dc01", "DC01", false, http.StatusForbidden},
		{"dc01", "dc01", false, http.StatusForbidden},
		{"dc01", "Dc01", false, http.StatusForbidden},
		{"DC01", "dc01", false, http.StatusForbidden},
		{"DC01", "DC01", false, http.StatusForbidden},
		{"dc01", "DC01", true, http.StatusOK},
	} {
		t.Run(fmt.Sprintf("%s_%s_%v", c.enrolled, c.presented, c.trashed), func(t *testing.T) {
			db, _, _ := identityLab(t)
			testutil.MustExec(t, db, `UPDATE dsc_settings SET reregistration_mode = 'deny', ephemeral_reregistration_mode = 'deny' WHERE id = 1`)
			testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-old', ?, 'waiting_for_registration')`, c.enrolled)
			if c.trashed {
				testutil.MustExec(t, db, `UPDATE agents SET deleted_at = '2026-01-01 00:00:00' WHERE agent_id = ?`, victimID)
			}
			if code := (machine{t, db, testutil.GenDSCClientCert(t)}).register(newID, c.presented); code != c.want {
				t.Errorf("registration = %d, want %d", code, c.want)
			}
			var waiting int
			if err := db.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = 'TEMP-old'`).Scan(&waiting); err != nil || (waiting == 0) != (c.want == http.StatusOK) {
				t.Errorf("%d pre-enrolment left (%v)", waiting, err)
			}
		})
	}
}

// Two pre-enrolments that differ by case: the one with the name presented is used.
func TestRegistration_ExactPreEnrolmentFirst(t *testing.T) {
	db, _, first := identityLab(t)
	testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state) VALUES ('TEMP-1', 'new01', 'x'), ('TEMP-2', 'NEW01', 'x'), ('TEMP-3', 'New01', 'x')`)
	if code := first.register(intruderID, "NEW01"); code != http.StatusOK {
		t.Fatalf("registration = %d", code)
	}
	var left string
	if err := db.QueryRow(`SELECT GROUP_CONCAT(agent_id) FROM (SELECT agent_id FROM agents WHERE agent_id LIKE 'TEMP-%' ORDER BY agent_id)`).Scan(&left); err != nil || left != "TEMP-1,TEMP-3" {
		t.Errorf("left %q (%v), want TEMP-1,TEMP-3", left, err)
	}
}
