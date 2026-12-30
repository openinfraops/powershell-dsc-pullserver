package dsc

import (
	"database/sql"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
)

// SetCertificateCompiler replaces the compilation started for a new certificate, or by an
// administrator, and returns the function that puts it back.
func SetCertificateCompiler(compile func(database *sql.DB, agentID, nodeName string) error) func() {
	old := compileNow
	compileNow = func(database *sql.DB, agentID, nodeName string, _ bool) error {
		return compile(database, agentID, nodeName)
	}
	return func() { compileNow = old }
}

// SetRepositoryCompiler replaces the repository and PowerShell only: the MOF that compile
// returns is then imported as usual. It returns the function that puts them back.
func SetRepositoryCompiler(compile func(nodeName string) []service.CompiledConfiguration) func() {
	old := syncNode
	syncNode = func(_ service.ConfigurationRepoConfig, _ []string, nodeName string, _ map[string][]string, _ string, process func([]service.CompiledConfiguration) (int, error)) (int, error) {
		return process(compile(nodeName))
	}
	return func() { syncNode = old }
}
