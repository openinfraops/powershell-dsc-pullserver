package routes

import (
	"database/sql"
	"net/http"
	"testing"
)

func TestRegisterDSCRoutesNoConflict(t *testing.T) {
	// Registering the DSC routes on a fresh mux must not trigger a ServeMux
	// conflict panic (the CertificateRotation/ModuleContent literals must remain
	// more specific than the {reports} wildcard).
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("RegisterDSCRoutes panicked: %v", r)
		}
	}()
	mux := http.NewServeMux()
	RegisterDSCRoutes(mux, (*sql.DB)(nil))
}
