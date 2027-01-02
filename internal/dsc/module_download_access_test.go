package dsc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
	"modernc.org/sqlite"
)

// certLookupFails makes the lookup of the node by its certificate fail, and only it.
type certLookupFails struct{ driver.Connector }

func (c certLookupFails) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return certLookupFailsConn{conn}, nil
}

type certLookupFailsConn struct{ driver.Conn }

func (c certLookupFailsConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "FROM agents WHERE certificate_thumbprint") {
		return nil, errors.New("injected: i/o timeout")
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func requestModule(database *sql.DB, cert *x509.Certificate) int {
	req := httptest.NewRequest(http.MethodGet, "/PSDSCPullServer.svc/x/ModuleContent?ModuleName=xMod&ModuleVersion=1.0", nil)
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	rec := httptest.NewRecorder()
	ModuleDownloadHandler(database)(rec, req)
	return rec.Code
}

// TestModuleDownload_NodeOfTheCertificate checks who receives a module, on the
// production schema: a node in the trash does not, a live node that carries the same
// certificate does, and callers without a known certificate are left unchanged.
func TestModuleDownload_NodeOfTheCertificate(t *testing.T) {
	database := setupSoftDeleteTestDB(t, true)
	testutil.MustExec(t, database, `UPDATE dsc_settings SET quarantine_enabled = 0 WHERE id = 1`)
	testutil.MustExec(t, database, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES ('xMod', '1.0', 'AA', ?)`, []byte("zip"))
	cert := testutil.GenDSCClientCert(t)
	seedAgentWithThumb(t, database, "TRASHED-1", certThumbprint(cert), sql.NullString{String: "2026-01-01 00:00:00", Valid: true})

	if code := requestModule(database, cert); code != http.StatusForbidden {
		t.Errorf("node in the trash: %d, want 403", code)
	}
	if n := countSoftDeleteNotifications(t, database, "TRASHED-1"); n != 1 {
		t.Errorf("%d notifications for the node in the trash, want 1", n)
	}
	for name, c := range map[string]*x509.Certificate{"no certificate": nil, "unknown certificate": testutil.GenDSCClientCert(t)} {
		if code := requestModule(database, c); code != http.StatusOK {
			t.Errorf("%s: %d, want 200", name, code)
		}
	}
	seedAgentWithThumb(t, database, "LIVE-1", certThumbprint(cert), sql.NullString{})
	if code := requestModule(database, cert); code != http.StatusOK {
		t.Errorf("live node with the same certificate: %d, want 200", code)
	}
}

// TestModuleDownload_LookupErrorFailsClosed: a database error while looking up the
// node is not an unknown certificate, so nothing is sent.
func TestModuleDownload_LookupErrorFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "modules.db")
	setup, err := store.OpenDB(&config.DBConfig{Driver: "sqlite", Database: path})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Migrate(setup, "sqlite"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	testutil.MustExec(t, setup, `INSERT INTO modules (name, version, checksum, zip_blob) VALUES ('xMod', '1.0', 'AA', ?)`, []byte("zip"))
	setup.Close()
	base, err := sqlite.NewConnector("file:" + filepath.ToSlash(path))
	if err != nil {
		t.Fatalf("connector: %v", err)
	}
	database := sql.OpenDB(certLookupFails{base})
	t.Cleanup(func() { database.Close() })
	testutil.InjectShared(t, database, true)

	if code := requestModule(database, testutil.GenDSCClientCert(t)); code != http.StatusServiceUnavailable {
		t.Errorf("lookup error: %d, want 503", code)
	}
}
