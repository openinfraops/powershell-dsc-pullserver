package handlers

import (
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/schema"
)

func TestParseCertTime(t *testing.T) {
	cases := []struct {
		in      string
		want    time.Time
		wantErr bool
	}{
		{in: "", want: time.Time{}},
		{in: "2024-01-02T03:04:05Z", want: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)},
		{in: "2024-01-02T03:04:05.0000000Z", want: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)},
		{in: "2024-01-02T03:04:05.1234567", want: time.Date(2024, 1, 2, 3, 4, 5, 123456700, time.UTC)},
		{in: "2024-01-02 03:04:05", want: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)},
		{in: "2024-01-02", want: time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)},
		{in: "Mon, 02 Jan 2024 03:04:05 GMT", want: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)},
		{in: "not-a-date", wantErr: true},
	}
	for _, c := range cases {
		got, err := parseCertTime(c.in)
		if c.wantErr && err == nil {
			t.Errorf("parseCertTime(%q): expected error", c.in)
			continue
		}
		if !c.wantErr && err != nil {
			t.Errorf("parseCertTime(%q): unexpected error %v", c.in, err)
			continue
		}
		if !c.wantErr && !got.Equal(c.want) {
			t.Errorf("parseCertTime(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestCertificateReplaced(t *testing.T) {
	cases := []struct {
		name               string
		oldThumb, newThumb string
		want               bool
	}{
		{name: "same cert (case-insensitive)", oldThumb: "AABBCC", newThumb: "aabbcc", want: false},
		{name: "different cert", oldThumb: "aabbcc", newThumb: "ddeeff", want: true},
		{name: "no new thumb", oldThumb: "aabbcc", newThumb: "", want: false},
		{name: "no new thumb ws", oldThumb: "aabbcc", newThumb: "   ", want: false},
		{name: "gains a certificate (old empty)", oldThumb: "", newThumb: "aabbcc", want: true},
		{name: "old empty ws, new set", oldThumb: "   ", newThumb: "aabbcc", want: true},
		{name: "both empty", oldThumb: "", newThumb: "", want: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := certificateReplaced(c.oldThumb, c.newThumb); got != c.want {
				t.Errorf("certificateReplaced(%q, %q) = %v, want %v", c.oldThumb, c.newThumb, got, c.want)
			}
		})
	}
}

func TestCertNeedsRotation(t *testing.T) {
	now := time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		notAfter     string
		renewalDays  int
		wantRotation bool
	}{
		{notAfter: "2024-01-22T00:00:00Z", renewalDays: 30, wantRotation: true},
		{notAfter: "2024-02-16T00:00:00Z", renewalDays: 30, wantRotation: false},
		{notAfter: "2023-12-01T00:00:00Z", renewalDays: 30, wantRotation: true},
		{notAfter: "garbage", renewalDays: 30, wantRotation: true},
		{notAfter: "2024-01-05T00:00:00Z", renewalDays: 0, wantRotation: false},
		{notAfter: "", renewalDays: 30, wantRotation: false},
	}
	for _, c := range cases {
		got, err := certNeedsRotation(c.notAfter, c.renewalDays, now)
		if err != nil {
			t.Errorf("certNeedsRotation(%q,%d): unexpected error %v", c.notAfter, c.renewalDays, err)
			continue
		}
		if got != c.wantRotation {
			t.Errorf("certNeedsRotation(%q,%d) = %v, want %v", c.notAfter, c.renewalDays, got, c.wantRotation)
		}
	}
}

// setupDscSettingsDB creates the dsc_settings table and inserts the id=1 row.
func setupDscSettingsDB(database *sql.DB, enabled bool) error {
	if _, err := database.Exec(`CREATE TABLE dsc_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		certificate_rotation_enabled INTEGER NOT NULL DEFAULT 0,
		certificate_renewal_days INTEGER NOT NULL DEFAULT 30,
		legacy_imported INTEGER NOT NULL DEFAULT 0,
		reregistration_mode TEXT NOT NULL DEFAULT 'deny',
		ephemeral_reregistration_mode TEXT NOT NULL DEFAULT 'approval',
		default_persistent INTEGER NOT NULL DEFAULT 1,
		persistent_name_regex TEXT NULL,
		non_persistent_name_regex TEXT NULL,
		drift_enabled INTEGER NULL,
		drift_detection_interval_mins INTEGER NULL,
		drift_transition_threshold INTEGER NULL,
		drift_period_hours INTEGER NULL,
		drift_alert_repeat_minutes INTEGER NULL,
		drift_max_resources_per_report INTEGER NULL,
		registration_validation_mode TEXT NOT NULL DEFAULT 'strict',
		group_deployment_enabled INTEGER NOT NULL DEFAULT 0,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return err
	}
	en := 0
	if enabled {
		en = 1
	}
	_, err := database.Exec(`INSERT INTO dsc_settings (id, certificate_rotation_enabled, certificate_renewal_days, legacy_imported) VALUES (1, ?, 30, 1)`, en)
	return err
}

func injectShared(t *testing.T, database *sql.DB, enableCertValidation bool) {
	t.Helper()
	oldShared := db.Shared()
	oldAppConfig := global.AppConfig
	t.Cleanup(func() {
		db.SetShared(oldShared)
		global.AppConfig = oldAppConfig
	})
	db.SetShared(database)
	global.AppConfig = &schema.AppConfig{
		DSCPullServer: schema.HTTPConfig{EnableClientCertValidation: schema.Ptr(enableCertValidation)},
	}
}

func TestCertificateRotationHandler_RotatesCert(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, true); err != nil {
		t.Fatal(err)
	}
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	oldThumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		agentID, "NODE", oldThumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	const newThumb = "aabbccddeeff00112233445566778899aabbccdd"
	body := fmt.Sprintf(`{"RotationInformation":{"CertificateInformation":{"Thumbprint":"%s","Subject":"NewSubj","Issuer":"NewIssuer","NotBefore":"2026-01-01T00:00:00Z","NotAfter":"2031-01-01T00:00:00Z"}}}`, newThumb)
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation", strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	CertificateRotationHandler(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var stored string
	if err := database.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, agentID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != newThumb {
		t.Fatalf("expected thumbprint %q, got %q", newThumb, stored)
	}
}

// TestCertificateRotationHandler_MarksNeedsRecompile verifies that a rotation
// which replaces the node's certificate thumbprint marks the agent
// needs_recompile=1: the compiled MOF (whose embedded credentials are encrypted
// with the previous certificate) must be recompiled with the new certificate.
func TestCertificateRotationHandler_MarksNeedsRecompile(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, true); err != nil {
		t.Fatal(err)
	}
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	oldThumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, needs_recompile) VALUES (?, ?, ?, ?, 0)`,
		agentID, "NODE", oldThumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	const newThumb = "aabbccddeeff00112233445566778899aabbccdd"
	body := fmt.Sprintf(`{"RotationInformation":{"CertificateInformation":{"Thumbprint":"%s","Subject":"NewSubj","Issuer":"NewIssuer","NotBefore":"2026-01-01T00:00:00Z","NotAfter":"2031-01-01T00:00:00Z"}}}`, newThumb)
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation", strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	CertificateRotationHandler(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var needs int
	if err := database.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, agentID).Scan(&needs); err != nil {
		t.Fatal(err)
	}
	if needs != 1 {
		t.Fatalf("expected needs_recompile=1 after certificate replacement, got %d", needs)
	}
}

// TestCertificateRotationHandler_SameCertKeepsNeedsRecompile verifies that a
// rotation that re-sends the SAME certificate thumbprint (metadata refresh, not
// a replacement) does NOT mark the agent for recompilation.
func TestCertificateRotationHandler_SameCertKeepsNeedsRecompile(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, true); err != nil {
		t.Fatal(err)
	}
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	thumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state, needs_recompile) VALUES (?, ?, ?, ?, 0)`,
		agentID, "NODE", thumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	body := fmt.Sprintf(`{"RotationInformation":{"CertificateInformation":{"Thumbprint":"%s","Subject":"NewSubj","Issuer":"NewIssuer","NotBefore":"2026-01-01T00:00:00Z","NotAfter":"2031-01-01T00:00:00Z"}}}`, thumb)
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation", strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	CertificateRotationHandler(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var needs int
	if err := database.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, agentID).Scan(&needs); err != nil {
		t.Fatal(err)
	}
	if needs != 0 {
		t.Fatalf("expected needs_recompile unchanged (0) when the certificate is unchanged, got %d", needs)
	}
}

// TestCertificateRotationHandler_StoresPublicKey verifies that the renewal
// stores the NEW certificate's public key (the "PublicKey" field of
// CertificateInformation, base64 DER §3.12) into certificate_public_key /
// certificate_key_algorithm.
func TestCertificateRotationHandler_StoresPublicKey(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, true); err != nil {
		t.Fatal(err)
	}
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	oldThumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		agentID, "NODE", oldThumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	// The new certificate's public key, base64-encoded (DER SubjectPublicKeyInfo).
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	pubKeyB64 := base64.StdEncoding.EncodeToString(der)

	const newThumb = "aabbccddeeff00112233445566778899aabbccdd"
	body := fmt.Sprintf(`{"RotationInformation":{"CertificateInformation":{"Thumbprint":"%s","Subject":"NewSubj","Issuer":"NewIssuer","NotBefore":"2026-01-01T00:00:00Z","NotAfter":"2031-01-01T00:00:00Z","PublicKey":"%s"}}}`, newThumb, pubKeyB64)
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation", strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	CertificateRotationHandler(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	var storedPubKey, storedAlgo string
	if err := database.QueryRow(`SELECT certificate_public_key, certificate_key_algorithm FROM agents WHERE agent_id = ?`, agentID).Scan(&storedPubKey, &storedAlgo); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedPubKey, "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("expected PEM PUBLIC KEY in certificate_public_key, got %q", storedPubKey)
	}
	if storedAlgo != "ECDSA" {
		t.Fatalf("expected certificate_key_algorithm ECDSA, got %q", storedAlgo)
	}
}

func TestCertificateRotationHandler_DisabledRejects(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, false); err != nil {
		t.Fatal(err)
	}
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	thumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		agentID, "NODE", thumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation",
		strings.NewReader(`{"CertificateInformation":{"Thumbprint":"aabbccddeeff00112233445566778899aabbccdd"}}`))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	CertificateRotationHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when rotation disabled, got %d", rec.Code)
	}
}

func TestMaybeSetCertificateRotationHeader_WithinWindow(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, true); err != nil {
		t.Fatal(err)
	}
	injectShared(t, database, false)

	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	future := time.Now().UTC().Add(10 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	if _, err := database.Exec(`INSERT INTO agents (agent_id, certificate_notafter) VALUES (?, ?)`, agentID, future); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	maybeSetCertificateRotationHeader(rec, database, agentID)
	if got := rec.Header().Get("DSC-certificateRotation"); got != "True" {
		t.Fatalf("expected DSC-certificateRotation: True, got %q", got)
	}
}

func TestMaybeSetCertificateRotationHeader_OutsideWindow(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, true); err != nil {
		t.Fatal(err)
	}
	injectShared(t, database, false)

	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	far := time.Now().UTC().Add(90 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	if _, err := database.Exec(`INSERT INTO agents (agent_id, certificate_notafter) VALUES (?, ?)`, agentID, far); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	maybeSetCertificateRotationHeader(rec, database, agentID)
	if got := rec.Header().Get("DSC-certificateRotation"); got != "" {
		t.Fatalf("expected no DSC-certificateRotation header, got %q", got)
	}
}

// TestCertificateRotationHandler_MtlsDisabledRejects verifies that a node-initiated
// certificate rotation is refused (403) when client-certificate validation is
// disabled: with enable_client_cert_validation=false the node identity cannot be
// established, so the rotation would be an unauthenticated replacement of a node's
// certificate (#4).
func TestCertificateRotationHandler_MtlsDisabledRejects(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, true); err != nil {
		t.Fatal(err)
	}
	// enable_client_cert_validation = false: the deployment opted out of mTLS.
	injectShared(t, database, false)

	cert := genDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	thumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		agentID, "NODE", thumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation",
		strings.NewReader(`{"CertificateInformation":{"Thumbprint":"aabbccddeeff00112233445566778899aabbccdd"}}`))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	CertificateRotationHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when client-certificate validation is disabled, got %d", rec.Code)
	}
	// The certificate must NOT have been replaced.
	var stored string
	if err := database.QueryRow(`SELECT certificate_thumbprint FROM agents WHERE agent_id = ?`, agentID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != thumb {
		t.Fatalf("expected thumbprint unchanged %q, got %q", thumb, stored)
	}
}

// TestCertificateRotationHandler_AuditsRotation verifies that a successful
// node-initiated certificate rotation writes an audit entry (actor node:<agent_id>,
// action agent.certificate_rotation) recording the before/after thumbprint (#4).
func TestCertificateRotationHandler_AuditsRotation(t *testing.T) {
	database := setupAgentsDB(t)
	if err := setupDscSettingsDB(database, true); err != nil {
		t.Fatal(err)
	}
	// The audit table must exist so the written entry is observable.
	if _, err := database.Exec(`CREATE TABLE audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_email TEXT,
		action TEXT,
		target TEXT,
		details TEXT,
		before_value TEXT,
		after_value TEXT,
		ip_address TEXT,
		created_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create audit table: %v", err)
	}
	injectShared(t, database, true)

	cert := genDSCClientCert(t)
	sum := sha1.Sum(cert.Raw)
	oldThumb := strings.ToLower(hex.EncodeToString(sum[:]))
	const agentID = "09B8DF8D-2A1E-11EE-84B4-005056B8D6BE"
	if _, err := database.Exec(`INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		agentID, "NODE", oldThumb, "compliant"); err != nil {
		t.Fatal(err)
	}

	const newThumb = "aabbccddeeff00112233445566778899aabbccdd"
	body := fmt.Sprintf(`{"RotationInformation":{"CertificateInformation":{"Thumbprint":"%s","Subject":"NewSubj","Issuer":"NewIssuer","NotBefore":"2026-01-01T00:00:00Z","NotAfter":"2031-01-01T00:00:00Z"}}}`, newThumb)
	req := httptest.NewRequest(http.MethodPost, "/PSDSCPullServer.svc/Nodes(AgentId='"+agentID+"')/CertificateRotation", strings.NewReader(body))
	req.SetPathValue("node", "Nodes(AgentId='"+agentID+"')")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	rec := httptest.NewRecorder()
	CertificateRotationHandler(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var actor, action, target, before, after string
	if err := database.QueryRow(`SELECT user_email, action, target, before_value, after_value FROM audit WHERE action = 'agent.certificate_rotation'`).Scan(&actor, &action, &target, &before, &after); err != nil {
		t.Fatalf("audit entry not found: %v", err)
	}
	if actor != "node:"+agentID {
		t.Fatalf("expected actor node:%s, got %q", agentID, actor)
	}
	if action != "agent.certificate_rotation" {
		t.Fatalf("expected action agent.certificate_rotation, got %q", action)
	}
	if target != "agent" {
		t.Fatalf("expected target agent, got %q", target)
	}
	if before != oldThumb {
		t.Fatalf("expected before_value %q, got %q", oldThumb, before)
	}
	if after != newThumb {
		t.Fatalf("expected after_value %q, got %q", newThumb, after)
	}
}
