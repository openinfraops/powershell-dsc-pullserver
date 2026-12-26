package agent_e2e

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certrotate"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/certstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/mofstore"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/netclient"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/state"
	sconfig "github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/routes"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/testutil"
)

type identityProvider struct{ id certstore.Identity }

func (p identityProvider) Provision() (tls.Certificate, error) { return p.id.TLS(), nil }

// rotationNode is a node registered on the real server, over TLS, with the validation of
// client certificates.
type rotationNode struct {
	db      *sql.DB
	rot     *certrotate.Rotator
	windows map[string]bool // the Windows store
	// lose makes the server treat a rotation and lose its answer.
	lose bool
	sum  string
}

func newRotationNode(t *testing.T) *rotationNode {
	t.Helper()
	db := testutil.SetupMigratedDB(t)
	testutil.InjectShared(t, db, true)
	sconfig.Current.Database.Driver = "sqlite"
	sconfig.Current.DSCPullServer.RegistrationKey = e2eRegKey
	n := &rotationNode{db: db, windows: map[string]bool{}, sum: strings.Repeat("ab", 32)}

	mux := http.NewServeMux()
	routes.RegisterDSCRoutes(mux, db)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.lose && strings.HasSuffix(r.URL.Path, "CertificateRotation") {
			mux.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		}
		mux.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	n.rot = &certrotate.Rotator{
		State: state.NewStore(filepath.Join(dir, "state.json")),
		Certs: certstore.NewStore(filepath.Join(dir, "certs"), e2eNodeName, 2048, 365*24*time.Hour, 30),
		Client: func(id certstore.Identity) (*dscpm.Client, error) {
			hc, err := netclient.New(netclient.Options{
				ServerURL: srv.URL, CAFile: ca, ProxyBypass: []string{"127.0.0.1"}, CertProvider: identityProvider{id}, MaxResponseBytes: 1 << 20,
				Retry: netclient.RetryOptions{MaxRetries: 1, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond},
			})
			if err != nil {
				return nil, err
			}
			return dscpm.New(hc, srv.URL+"/PSDSCPullServer.svc"), nil
		},
		Import: func(id certstore.Identity) error { n.windows[id.Cert.Thumbprint] = true; return nil },
		Remove: func(thumb string) error { delete(n.windows, thumb); return nil },
	}

	id := n.current(t)
	n.windows[id.Cert.Thumbprint] = true
	client, err := n.rot.Client(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(context.Background(), e2eAgentID, dscpm.RegisterRequest{
		AgentInformation: dscpm.AgentInfo{NodeName: e2eNodeName, LCMVersion: "2.0"},
		RegistrationInformation: dscpm.RegistrationInfo{
			RegistrationMessageType: "ConfigurationRepository", CertificateInformation: certrotate.CertInfo(id.Cert),
		},
	}, []byte(e2eRegKey)); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := n.rot.State.Update(func(s *state.State) error {
		s.Enrolled, s.AgentID, s.WindowsCert = true, e2eAgentID, id.Cert.Thumbprint
		payload, err := mofstore.MofSignaturePayload("app", n.sum, e2eAgentID)
		if err != nil {
			return err
		}
		sig, err := certrotate.Signer(id).Sign(payload)
		s.Configs = map[string]state.ConfigState{"app": {Checksum: n.sum, Signature: sig}}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *rotationNode) current(t *testing.T) certstore.Identity {
	t.Helper()
	id, err := n.rot.Certs.Current()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// ask makes the server ask for another certificate, like the button of the console.
func (n *rotationNode) ask(t *testing.T) {
	t.Helper()
	mustExecDB(t, n.db, `UPDATE agents SET force_cert_rotation = 1, needs_recompile = 0 WHERE agent_id = ?`, e2eAgentID)
}

// checkRotated: the node and the server have the same new certificate, the former one is
// kept, and the applied configuration is signed with the new key.
func (n *rotationNode) checkRotated(t *testing.T, before certstore.Identity) {
	t.Helper()
	id := n.current(t)
	if id.Cert.Thumbprint == before.Cert.Thumbprint {
		t.Fatal("the certificate did not change")
	}
	var thumb, der string
	var recompile int
	if err := n.db.QueryRow(`SELECT certificate_thumbprint, certificate_der, needs_recompile FROM agents WHERE agent_id = ?`, e2eAgentID).Scan(&thumb, &der, &recompile); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(thumb, id.Cert.Thumbprint) || der != id.Cert.DER || recompile != 1 {
		t.Fatalf("server: thumbprint %q, want %q; same certificate = %v; recompile = %d", thumb, id.Cert.Thumbprint, der == id.Cert.DER, recompile)
	}
	st, err := n.rot.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.Rotation != "" || st.WindowsCert != id.Cert.Thumbprint || st.FormerCert.Thumbprint != before.Cert.Thumbprint || st.FormerCert.Serial != before.Serial().Text(16) {
		t.Fatalf("state = %+v", st)
	}
	if !n.windows[id.Cert.Thumbprint] || !n.windows[before.Cert.Thumbprint] || len(n.windows) != 2 {
		t.Fatalf("Windows store = %v", n.windows)
	}
	payload, _ := mofstore.MofSignaturePayload("app", n.sum, e2eAgentID)
	if !certrotate.Signer(id).Verify(payload, st.Configs["app"].Signature) {
		t.Fatal("the applied configuration is not signed with the new key")
	}
	if _, err := n.rot.Certs.Next().Load(); err == nil {
		t.Fatal("the prepared certificate was left")
	}
}

func TestRotation(t *testing.T) {
	n := newRotationNode(t)
	ctx := context.Background()
	client, err := n.rot.Client(n.current(t))
	if err != nil {
		t.Fatal(err)
	}
	asked := func() bool {
		if _, _, err := client.GetDscAction(ctx, e2eAgentID, nil); err != nil {
			t.Fatalf("GetDscAction: %v", err)
		}
		return client.RotationRequested()
	}
	if asked() {
		t.Fatal("nobody asked for a rotation")
	}
	for range 2 { // the second time, the oldest certificate leaves the Windows store
		n.ask(t)
		before := n.current(t)
		if client, err = n.rot.Client(before); err != nil {
			t.Fatal(err)
		}
		if !asked() {
			t.Fatal("the request of the server was not seen")
		}
		if changed, err := n.rot.Rotate(ctx); !changed || err != nil {
			t.Fatalf("Rotate: %v, %v", changed, err)
		}
		n.checkRotated(t, before)
	}
	if changed, err := n.rot.Resolve(ctx); changed || err != nil {
		t.Fatalf("nothing to resolve: %v, %v", changed, err)
	}
}

// TestRotationRefused: the server does not want it. The node keeps its certificate, and
// the one prepared serves for the next attempt.
func TestRotationRefused(t *testing.T) {
	n := newRotationNode(t)
	before := n.current(t)
	for range 2 {
		if changed, err := n.rot.Rotate(context.Background()); changed || err == nil {
			t.Fatalf("Rotate: %v, %v; want an error", changed, err)
		}
		if st, _ := n.rot.State.Load(); st.Rotation != "" || n.current(t).Cert.Thumbprint != before.Cert.Thumbprint || len(n.windows) != 2 {
			t.Fatalf("state = %q, Windows store = %v", st.Rotation, n.windows)
		}
	}
	n.ask(t)
	if changed, err := n.rot.Rotate(context.Background()); !changed || err != nil {
		t.Fatalf("Rotate: %v, %v", changed, err)
	}
	n.checkRotated(t, before)
}

// TestRotationAnswerLost: the server took the certificate but the agent did not see the
// answer. It finds out with both certificates.
func TestRotationAnswerLost(t *testing.T) {
	n := newRotationNode(t)
	before := n.current(t)
	n.ask(t)
	n.lose = true
	if changed, err := n.rot.Rotate(context.Background()); !changed || err != nil {
		t.Fatalf("Rotate: %v, %v", changed, err)
	}
	n.checkRotated(t, before)
}

// TestRotationInterrupted: the agent stops at each step, and the next run ends it.
func TestRotationInterrupted(t *testing.T) {
	for _, c := range []struct {
		name     string
		accepted bool // the server knows the new certificate
		phase    string
	}{
		{"before the request", false, state.RotationSent},
		{"after the request", true, state.RotationSent},
		{"while the files change", true, state.RotationAccepted},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newRotationNode(t)
			before := n.current(t)
			next, err := n.rot.Certs.Next().New()
			if err != nil {
				t.Fatal(err)
			}
			if err := n.rot.Certs.Next().Save(next); err != nil {
				t.Fatal(err)
			}
			n.windows[next.Cert.Thumbprint] = true
			if c.accepted {
				mustExecDB(t, n.db, `UPDATE agents SET certificate_thumbprint = ? WHERE agent_id = ?`, next.Cert.Thumbprint, e2eAgentID)
			}
			if err := n.rot.State.Update(func(s *state.State) error {
				s.Rotation = c.phase
				if c.phase == state.RotationAccepted {
					return certrotate.Adopt(s, before, next)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if c.phase == state.RotationAccepted {
				// One of the two files is already the new one.
				key, err := os.ReadFile(filepath.Join(filepath.Dir(n.rot.State.Path()), "certs", "next", "agent.key"))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(filepath.Dir(n.rot.State.Path()), "certs", "agent.key"), key, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			changed, err := n.rot.Resolve(context.Background())
			if err != nil || changed != c.accepted {
				t.Fatalf("Resolve: %v, %v; want %v", changed, err, c.accepted)
			}
			want := before
			if c.accepted {
				want = next
			}
			st, _ := n.rot.State.Load()
			if got := n.current(t).Cert.Thumbprint; got != want.Cert.Thumbprint || st.Rotation != "" {
				t.Fatalf("certificate = %q, want %q; rotation = %q", got, want.Cert.Thumbprint, st.Rotation)
			}
		})
	}
}
