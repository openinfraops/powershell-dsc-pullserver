package dsc

import "database/sql"

// SetCertificateCompiler replaces the compilation started for a new certificate and
// returns the function that puts it back.
func SetCertificateCompiler(compile func(database *sql.DB, agentID, nodeName string) error) func() {
	old := compileForCertificate
	compileForCertificate = compile
	return func() { compileForCertificate = old }
}
