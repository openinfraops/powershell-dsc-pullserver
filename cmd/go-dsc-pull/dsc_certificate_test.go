package main

import (
	"crypto/sha1" // #nosec G505 -- a thumbprint is a SHA-1
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

// The DSC port checks the certificate before the protocol handlers: 401 when no node has it,
// 403 when it is the one of another node.
func TestDSCPort_Certificate(t *testing.T) {
	db := testutil.SetupReregServerDB(t)
	config.Current.DSCPullServer.EnableClientCertValidation = config.Ptr(true)
	nodeCert, otherCert, unknownCert := testutil.GenDSCClientCert(t), testutil.GenDSCClientCert(t), testutil.GenDSCClientCert(t)
	thumbprint := func(c *x509.Certificate) string {
		sum := sha1.Sum(c.Raw) // #nosec G401 -- a thumbprint is a SHA-1
		return hex.EncodeToString(sum[:])
	}
	const nodeID, otherID = "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002"
	for id, cert := range map[string]*x509.Certificate{nodeID: nodeCert, otherID: otherCert} {
		testutil.MustExec(t, db, `INSERT INTO agents (agent_id, node_name, state, certificate_thumbprint) VALUES (?, ?, 'Success', ?)`, id, "N-"+id, thumbprint(cert))
	}
	port, _ := buildRunHandlers(db, nil, fstest.MapFS{})
	for _, tc := range []struct {
		name string
		cert *x509.Certificate
		want int
	}{
		{"its own", nodeCert, http.StatusNotFound}, // accepted: the report does not exist
		{"the one of another node", otherCert, http.StatusForbidden},
		{"not known", unknownCert, http.StatusUnauthorized},
		{"none", nil, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/PSDSCPullServer.svc/Nodes(AgentId='"+nodeID+"')/Reports(JobId='bbbbbbbb-0000-0000-0000-000000000001')", nil)
			req.TLS = &tls.ConnectionState{}
			if tc.cert != nil {
				req.TLS.PeerCertificates = []*x509.Certificate{tc.cert}
			}
			rec := httptest.NewRecorder()
			port.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
		})
	}
}
