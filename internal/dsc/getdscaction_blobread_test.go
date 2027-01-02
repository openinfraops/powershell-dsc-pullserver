package dsc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"modernc.org/sqlite"
)

// ---------------------------------------------------------------
// Item-8 perf assertion: GetDscAction must compare against the stored
// mof_sha256 column, not re-read and re-hash the blob (which would issue a
// statement touching mof_file on every node poll).
// ---------------------------------------------------------------

// blobQueryRecorder records whether any SQL statement issued during a call
// contains the mof_file column, so the test can prove the blob is not loaded for
// the comparison.
type blobQueryRecorder struct {
	mofFileSeen bool
}

type blobConnector struct {
	base driver.Connector
	rec  *blobQueryRecorder
}

func (c blobConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &blobConn{Conn: conn, rec: c.rec}, nil
}

func (c blobConnector) Driver() driver.Driver { return c.base.Driver() }

type blobConn struct {
	driver.Conn
	rec *blobQueryRecorder
}

func (c *blobConn) Unwrap() driver.Conn { return c.Conn }

func (c *blobConn) note(query string) {
	if strings.Contains(strings.ToLower(query), "mof_file") {
		c.rec.mofFileSeen = true
	}
}

func (c *blobConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.note(query)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c *blobConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.note(query)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

// PrepareContext notes the statement and lets the underlying driver prepare it
// (database/sql prepares statements by default, so the query text is most
// reliably observed here).
func (c *blobConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	c.note(query)
	if pc, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return pc.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *blobConn) Prepare(query string) (driver.Stmt, error) {
	c.note(query)
	return c.Conn.Prepare(query)
}

// openBlobCountingDB opens an in-memory SQLite database whose SQL statements are
// monitored for reads of the mof_file column.
func openBlobCountingDB(t *testing.T) (*sql.DB, *blobQueryRecorder) {
	t.Helper()
	rec := &blobQueryRecorder{}
	connector, err := sqlite.NewConnector(":memory:")
	if err != nil {
		t.Fatalf("sqlite connector: %v", err)
	}
	db := sql.OpenDB(blobConnector{base: connector, rec: rec})
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db, rec
}

// buildDSCSchema applies the production schema (via the migration runner) on the
// given (counting) database so the GetDscAction handler sees every table/column.
func buildDSCSchema(t *testing.T, database *sql.DB) {
	t.Helper()
	if err := store.Migrate(database, "sqlite"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
}

// TestGetDscActionDoesNotReadTheBlob verifies (item 8) that a GetDscAction for a
// node whose configuration has a populated mof_sha256 column issues NO statement
// containing mof_file: the comparison is done against the stored checksum.
func TestGetDscActionDoesNotReadTheBlob(t *testing.T) {
	database, rec := openBlobCountingDB(t)
	buildDSCSchema(t, database)
	testutil.InjectShared(t, database, true)
	config.Current.Database.Driver = "sqlite"

	cert := testutil.GenDSCClientCert(t)
	thumb := thumbprintOf(t, cert)
	testutil.MustExec(t, database, `INSERT INTO agents (agent_id, node_name, certificate_thumbprint, state) VALUES (?, ?, ?, ?)`,
		dscAgentID, dscNodeName, thumb, "compliant")
	testutil.MustExec(t, database, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES (?, ?)`,
		dscAgentID, dscConfigName)

	mof := []byte("instance of MSFT_RoleResource as $ref { ResourceID = \"[xWebSite]demo\"; };")
	checksum := store.MofSHA256(mof)
	testutil.MustExec(t, database, `INSERT INTO configuration_model (name, mof_file, mof_sha256, uploaded_by) VALUES (?, ?, ?, ?)`,
		dscConfigName, mof, checksum, "test")

	body := fmt.Sprintf(`{"ClientStatus":[{"ConfigurationName":%q,"Checksum":%q,"ChecksumAlgorithm":"SHA-256"}]}`,
		dscConfigName, checksum)
	req := httptest.NewRequest(http.MethodPost,
		"/PSDSCPullServer.svc/Nodes(AgentId='"+dscAgentID+"')/GetDscAction",
		strings.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	// Ignore statements issued during schema build/seeding; measure only the
	// GetDscAction call.
	rec.mofFileSeen = false
	rec2 := httptest.NewRecorder()
	GetDscActionNodeHandlerWithId(store.NewNodeStore(database, ""), rec2, req, dscAgentID)

	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec2.Code, rec2.Body.String())
	}
	var resp schema.DscActionResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.NodeStatus != "OK" {
		t.Fatalf("expected NodeStatus OK, got %q", resp.NodeStatus)
	}
	if rec.mofFileSeen {
		t.Fatalf("GetDscAction read the mof_file blob for a config with a stored mof_sha256 (item 8 regression)")
	}
}
