package handlers

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/db"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/global"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
)

// compileNodeConfig compiles a node's configuration from the configuration
// repository and assigns the generated MOFs to the agent. Returns nil if
// compilation is not enabled or the repository is incomplete (nothing to do).
func compileNodeConfig(database *sql.DB, agentId, nodeName string) error {
	repoSettings, err := db.GetConfigurationRepoSettings(database)
	if err != nil || !repoSettings.CompileOnNodeRegistration {
		return nil
	}
	if strings.TrimSpace(repoSettings.URL) == "" || strings.TrimSpace(repoSettings.Directory) == "" || strings.TrimSpace(repoSettings.CompilerScript) == "" {
		return nil
	}
	nodeTags, _ := db.GetLegacyCompilationTags(database, agentId)
	if nodeTags == nil {
		nodeTags = map[string][]string{}
	}
	configNames := []string{}
	rows, queryErr := database.Query(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, agentId)
	if queryErr == nil {
		for rows.Next() {
			var name string
			if rows.Scan(&name) == nil && name != "" {
				configNames = append(configNames, name)
			}
		}
		rows.Close()
	}
	if len(configNames) == 0 {
		configNames = append(configNames, nodeName)
	}
	repoConfig := service.ConfigurationRepoConfig{
		URL:                         repoSettings.URL,
		Branch:                      repoSettings.Branch,
		Directory:                   repoSettings.Directory,
		CompilerScript:              repoSettings.CompilerScript,
		PowerShellExecutable:        repoSettings.PowerShellExecutable,
		RepositoryUsername:          repoSettings.RepositoryUsername,
		RepositoryPassword:          repoSettings.RepositoryPassword,
		SecretCertificateFile:       global.SecretCertFile(),
		SecretCertificateThumbprint: global.SecretCertThumbprint(),
	}
	// Node's CURRENT certificate (DER base64) used to encrypt the MOF
	// credentials. Empty if unavailable/stale (the compiler will then inject
	// no encrypted value, without breaking the compilation).
	certDER, _ := db.GetAgentCurrentCertificateDER(database, agentId)
	_, compileErr := service.RunConfigurationRepoSyncForNodeContext(repoConfig, configNames, nodeName, nodeTags, certDER, func(compiled []service.CompiledConfiguration) (int, error) {
		assignments := make(map[string]string, len(compiled)+1)
		assignments[strings.ToLower(strings.TrimSpace(nodeName))] = agentId
		for _, configuration := range compiled {
			assignments[strings.ToLower(strings.TrimSpace(configuration.Name))] = agentId
		}
		return db.ImportCompiledConfigurationsAndAssign(database, compiled, assignments)
	})
	return compileErr
}

// triggerNodeRecompileAsync runs a node's compilation in the background and
// resets the needs_recompile flag to 0 on success. Opens its own DB connection
// (the node may be compiled after the handler has already responded).
func triggerNodeRecompileAsync(agentId, nodeName string) {
	finish := service.MarkNodeCompileStart(nodeName)
	go func() {
		defer finish()
		database := db.Shared()
		// Compilation is asynchronous: it may be triggered by a handler
		// that responds before the shared connection is still available
		// (and, in tests, after teardown has reset shared to nil).
		// We must not crash if the database is not (or no longer) accessible.
		if database == nil {
			return
		}
		if err := compileNodeConfig(database, agentId, nodeName); err != nil {
			_ = logs.WriteLogFile(fmt.Sprintf("[RECOMPILE] Compilation failed for %s: %v", nodeName, err))
			return
		}
		_, _ = database.Exec(`UPDATE agents SET needs_recompile = 0 WHERE agent_id = ?`, agentId)
		_ = logs.WriteLogFile(fmt.Sprintf("[RECOMPILE] Compilation completed for %s", nodeName))
	}()
}
