package dsc_test

import (
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/dsc"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/testutil"
)

const reinstalledID = "cccccccc-0000-0000-0000-000000000003"

// compilations records the nodes compiled for a new certificate, with the certificate
// that the compiler would get.
type compilations struct {
	mu   sync.Mutex
	ders []string
	err  error
}

func (c *compilations) compile(db *sql.DB, agentID, _ string) error {
	der, _ := store.GetAgentCurrentCertificateDER(db, agentID)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ders = append(c.ders, der)
	return c.err
}

func (c *compilations) want(t *testing.T, step string, n int) {
	t.Helper()
	service.WaitForCompiles(5 * time.Second)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.ders) != n {
		t.Fatalf("%s: %d compilations, want %d", step, len(c.ders), n)
	}
	for _, der := range c.ders {
		if der == "" {
			t.Fatalf("%s: compiled without the certificate of the node", step)
		}
	}
}

func certificateLab(t *testing.T, repository bool) (*sql.DB, machine, machine, *compilations) {
	t.Helper()
	db, node, renewed := identityLab(t)
	// The registrations of the lab start a compilation that clears needs_recompile.
	service.WaitForCompiles(5 * time.Second)
	c := &compilations{}
	t.Cleanup(dsc.SetCertificateCompiler(c.compile))
	t.Cleanup(func() { service.WaitForCompiles(5 * time.Second) })
	if repository {
		// Compilation on registration stays off: it is about new nodes.
		if err := store.SaveConfigurationRepoSettings(db, "sqlite", store.ConfigurationRepoSettings{URL: "https://git.example.test/r.git", Directory: "repo", CompilerScript: "c.ps1", SyncIntervalMins: 60}); err != nil {
			t.Fatal(err)
		}
	}
	testutil.MustExec(t, db, `UPDATE dsc_settings SET certificate_rotation_enabled = 1, reregistration_mode = 'allow', ephemeral_reregistration_mode = 'allow' WHERE id = 1`)
	testutil.MustExec(t, db, `UPDATE agents SET needs_recompile = 0`)
	return db, node, renewed, c
}

func (m machine) rotate(agentID string, to machine) int {
	m.t.Helper()
	sum := sha1.Sum(to.cert.Raw)
	body := fmt.Sprintf(`{"RotationInformation":{"CertificateInformation":{"Thumbprint":%q}}}`, hex.EncodeToString(sum[:]))
	return m.do(http.MethodPost, agentID, "", body, func(w http.ResponseWriter, r *http.Request) {
		dsc.CertificateRotationHandler(store.NewNodeStore(m.db, config.Current.Database.Driver), w, r)
	}).Code
}

func marked(t *testing.T, db *sql.DB) bool {
	t.Helper()
	service.WaitForCompiles(5 * time.Second)
	var n int
	if err := db.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, victimID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func TestRotationCompilesAtTheFirstContact(t *testing.T) {
	db, node, renewed, c := certificateLab(t, true)
	if code := node.rotate(victimID, renewed); code != http.StatusCreated {
		t.Fatalf("rotation: %d", code)
	}
	c.want(t, "the new certificate was not presented yet", 0)
	if code := renewed.action(victimID); code != http.StatusOK {
		t.Fatalf("first contact: %d", code)
	}
	c.want(t, "first contact", 1)
	if marked(t, db) {
		t.Error("the node is still marked after its compilation")
	}
	renewed.action(victimID)
	renewed.download(victimID, "DC01")
	c.want(t, "next contacts", 1)
}

// Another compilation of the node, started before the rotation, ends after it and
// clears the mark: the new certificate must still be taken into account.
func TestRotationSurvivesAnotherCompilation(t *testing.T) {
	db, node, renewed, c := certificateLab(t, true)
	node.rotate(victimID, renewed)
	testutil.MustExec(t, db, `UPDATE agents SET needs_recompile = 0`)
	renewed.action(victimID)
	c.want(t, "first contact", 1)
}

func TestNewRegistrationCompilesForItsCertificate(t *testing.T) {
	db, node, renewed, c := certificateLab(t, true)
	if code := node.register(victimID, "DC01"); code != http.StatusOK {
		t.Fatalf("same certificate: %d", code)
	}
	c.want(t, "same certificate", 0)
	if code := renewed.register(victimID, "DC01"); code != http.StatusOK {
		t.Fatalf("other certificate: %d", code)
	}
	c.want(t, "other certificate", 1)
	if marked(t, db) {
		t.Error("the node is still marked after its compilation")
	}
}

// A reinstalled node comes back under its name with another id and certificate.
func TestReinstalledNodeCompilesForItsCertificate(t *testing.T) {
	db, _, renewed, c := certificateLab(t, true)
	if code := renewed.register(reinstalledID, "DC01"); code != http.StatusOK {
		t.Fatalf("registration: %d", code)
	}
	c.want(t, "reinstalled node", 1)
	var n int
	if err := db.QueryRow(`SELECT needs_recompile FROM agents WHERE agent_id = ?`, reinstalledID).Scan(&n); err != nil || n != 0 {
		t.Errorf("needs_recompile = %d after the compilation (%v)", n, err)
	}
}

func TestCertificateCompilationThatCannotRun(t *testing.T) {
	db, node, renewed, c := certificateLab(t, true)
	c.err = errors.New("the script failed")
	node.rotate(victimID, renewed)
	renewed.action(victimID)
	c.want(t, "failure", 1)
	if !marked(t, db) {
		t.Error("a failed compilation must leave the node marked")
	}

	db, node, renewed, c = certificateLab(t, false)
	node.rotate(victimID, renewed)
	renewed.action(victimID)
	c.want(t, "no repository", 0)
	if !marked(t, db) {
		t.Error("without a repository the node must stay marked")
	}
}
