package dsc

import (
	"database/sql"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

// SetCertificateCompiler replaces the compilation started for a new certificate, or by an
// administrator, and returns the function that puts it back.
func SetCertificateCompiler(compile func(database *sql.DB, agentID, nodeName string) error) func() {
	old := compileNow
	compileNow = func(database *sql.DB, agentID, nodeName string, _ compileReason) error {
		return compile(database, agentID, nodeName)
	}
	return func() {
		service.WaitForCompiles(5 * time.Second) // one can still run at the end of a test
		compileNow = old
	}
}

// SetRepositoryCompiler replaces the repository and PowerShell only: the MOF that compile
// returns for a commit is then imported as usual. It returns the function that puts them back.
func SetRepositoryCompiler(compile func(commit string) []service.CompiledConfiguration) func() {
	old := syncNode
	syncNode = func(repo service.ConfigurationRepoConfig, _ []string, _ string, _ map[string][]string, _ string, process func([]service.CompiledConfiguration) (int, error)) (int, error) {
		commit, _, err := repo.ImportedCommit.Get()
		if err != nil {
			return 0, err
		}
		return process(compile(commit))
	}
	return func() {
		service.WaitForCompiles(5 * time.Second)
		syncNode = old
	}
}

// SetFindPreEnrolment replaces the search of a pre-enrolment and returns the function that
// puts it back.
func SetFindPreEnrolment(find func(database *sql.DB, nodeName string) (string, error)) func() {
	old := findPreEnrolment
	findPreEnrolment = find
	return func() { findPreEnrolment = old }
}
