package agent_e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

// wrongChecksum is a valid lowercase hex SHA-256 that we know is not the real
// checksum of the seeded MOF, so GetDscAction answers GetConfiguration.
const wrongChecksum = "0000000000000000000000000000000000000000000000000000000000000000"

// TestPullDownloadsConfigurationWithChecksum walks the download half of the
// protocol against the mounted server: GetDscAction -> GetConfiguration, then
// ConfigurationContent -> bytes whose SHA-256 the client verifies against the
// Checksum header (review F4/F8, WP4 acceptance).
func TestPullDownloadsConfigurationWithChecksum(t *testing.T) {
	srv, db := startServer(t)
	client := newAgentClient(t, srv)

	// A node bound to a configuration, with the configuration present in the
	// server's configuration_model.
	mof := []byte("// e2e web site configuration (synthetic MOF)\n")
	seedAgent(t, db, e2eAgentID, e2eNodeName, "Success", e2eConfigName)
	expected := seedConfig(t, db, e2eConfigName, mof)

	// The migration sets quarantine_enabled=1 by default, which would make the
	// tagless seeded node quarantined and ConfigurationContent would 403. Turn it
	// off so the happy-path download is exercised.
	mustExecDB(t, db, `UPDATE dsc_settings SET quarantine_enabled = 0 WHERE id = 1`)

	// The node reports a checksum that does not match (it has nothing yet), so
	// the server must tell it to download the configuration.
	action, _, err := client.GetDscAction(context.Background(), e2eAgentID, []dscpm.ClientStatus{
		{ConfigurationName: e2eConfigName, Checksum: wrongChecksum, ChecksumAlgorithm: "SHA-256"},
	})
	if err != nil {
		t.Fatalf("GetDscAction: %v", err)
	}
	if action.NodeStatus != "GetConfiguration" {
		t.Fatalf("NodeStatus = %q, want GetConfiguration", action.NodeStatus)
	}
	if len(action.Details) != 1 || action.Details[0].ConfigurationName != e2eConfigName || action.Details[0].Status != "GetConfiguration" {
		t.Fatalf("Details = %+v, want [{webconfig GetConfiguration}]", action.Details)
	}

	// Download the MOF and verify its checksum header against the bytes (fail
	// closed: an unverified download must be an error).
	data, hdr, err := client.ConfigurationContent(context.Background(), e2eAgentID, e2eConfigName)
	if err != nil {
		t.Fatalf("ConfigurationContent: %v", err)
	}
	if !bytes.Equal(data, mof) {
		t.Fatalf("downloaded MOF differs from the seeded MOF")
	}
	got, err := dscpm.VerifyChecksum(data, hdr)
	if err != nil {
		t.Fatalf("VerifyChecksum: %v", err)
	}
	if got != expected {
		t.Fatalf("verified checksum = %q, want %q", got, expected)
	}
}

// TestReportWithMetaDataMarksApplied sends a report whose StatusData carries the
// real LCM MetaData/CurrentChecksum shape and asserts the server records the
// applied configuration and promotes the node to Success (review F4). Without
// the MetaData key the server ignores the report for the web state
// (sendreport.go mofApplied); this guards that regression.
func TestReportWithMetaDataMarksApplied(t *testing.T) {
	srv, db := startServer(t)
	client := newAgentClient(t, srv)

	mof := []byte("// e2e web site configuration (synthetic MOF)\n")
	seedAgent(t, db, e2eAgentID, e2eNodeName, "Pending", e2eConfigName)
	applied := seedConfig(t, db, e2eConfigName, mof)

	// Progressive rollout must be on for the applied checksum to be recorded.
	mustExecDB(t, db, `UPDATE dsc_settings SET group_deployment_enabled = 1 WHERE id = 1`)

	rep := dscpm.Report{
		JobId:               e2eJobID,
		OperationType:       "Initial",
		RefreshMode:         "Push",
		Status:              "Success",
		ReportFormatVersion: "2.0",
		StartTime:           "2026-01-01T00:00:00Z",
		EndTime:             "2026-01-01T00:01:00Z",
		RebootRequested:     false,
		Errors:              []string{},
		StatusData:          []string{metaDataEntry(e2eConfigName, applied)},
		AdditionalData:      []dscpm.KeyValue{{Key: "DscAgent", Value: "test"}},
	}
	if _, err := client.SendReport(context.Background(), e2eAgentID, rep); err != nil {
		t.Fatalf("SendReport: %v", err)
	}

	var appliedName, appliedChecksum, state string
	err := db.QueryRow(`SELECT applied_config_name, applied_config_checksum, state FROM agents WHERE agent_id = ?`, e2eAgentID).Scan(&appliedName, &appliedChecksum, &state)
	if err != nil {
		t.Fatalf("query agent applied state: %v", err)
	}
	if appliedName != e2eConfigName {
		t.Fatalf("applied_config_name = %q, want %q", appliedName, e2eConfigName)
	}
	if appliedChecksum != applied {
		t.Fatalf("applied_config_checksum = %q, want %q", appliedChecksum, applied)
	}
	if state != "Success" {
		t.Fatalf("node state = %q, want Success (report with MetaData must promote the node)", state)
	}

	// The report must still deserialise into the server's schema (the shape the
	// web console reads).
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var parsed schema.DscReport
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("report does not deserialise into schema.DscReport: %v", err)
	}
	if parsed.JobId != rep.JobId || parsed.Status != rep.Status {
		t.Fatalf("round-tripped report mismatch: %+v", parsed)
	}
}

// TestModuleDownloadVerifiesChecksum exercises ModuleContent against the mounted
// server: the client downloads the zip and verifies the Checksum header against
// the bytes (review F9/WP4). The server stores the module checksum as uppercase
// hex, so the request carries the same value to match exactly.
func TestModuleDownloadVerifiesChecksum(t *testing.T) {
	srv, db := startServer(t)
	client := newAgentClient(t, srv)

	moduleName, moduleVersion := "xWebSite", "2.6.0.0"
	zip := []byte("PK\x03\x04 fake module zip payload")
	sum := sha256.Sum256(zip)
	storedChecksum := strings.ToUpper(hex.EncodeToString(sum[:]))
	seedModule(t, db, moduleName, moduleVersion, storedChecksum, zip)

	data, hdr, err := client.ModuleContent(context.Background(), moduleName, moduleVersion, storedChecksum)
	if err != nil {
		t.Fatalf("ModuleContent: %v", err)
	}
	if !bytes.Equal(data, zip) {
		t.Fatalf("downloaded module zip differs from the seeded zip")
	}
	got, err := dscpm.VerifyChecksum(data, hdr)
	if err != nil {
		t.Fatalf("VerifyChecksum: %v", err)
	}
	if !strings.EqualFold(got, storedChecksum) {
		t.Fatalf("verified checksum = %q, want %q", got, storedChecksum)
	}
}
