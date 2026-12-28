package dsc

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// compileNodeConfig compiles a node's configuration from the configuration
// repository and assigns the generated MOFs to the agent. Returns nil if
// compilation is not enabled or the repository is incomplete (nothing to do).
func compileNodeConfig(database *sql.DB, agentId, nodeName string) error {
	repoSettings, err := store.GetConfigurationRepoSettings(database)
	if err != nil || !repoSettings.CompileOnNodeRegistration || !repositoryConfigured(repoSettings) {
		return nil
	}
	return compileNodeFrom(database, repoSettings, agentId, nodeName)
}

// repositoryConfigured reports whether the server has what it takes to compile.
func repositoryConfigured(s store.ConfigurationRepoSettings) bool {
	return strings.TrimSpace(s.URL) != "" && strings.TrimSpace(s.Directory) != "" && strings.TrimSpace(s.CompilerScript) != ""
}

// nodeRepoConfig returns the settings to compile a single node. With the deployment
// rings, the node gets the last imported commit: the latest one may not be validated by
// the rings upstream (#53). Without rings there is nothing to bypass.
func nodeRepoConfig(database *sql.DB, repoSettings store.ConfigurationRepoSettings) (service.ConfigurationRepoConfig, error) {
	rings, err := store.RolloutSwitch(database)
	if err != nil {
		return service.ConfigurationRepoConfig{}, fmt.Errorf("read whether the deployment rings are enabled: %w", err)
	}
	return service.ConfigurationRepoConfig{
		URL:                         repoSettings.URL,
		Branch:                      repoSettings.Branch,
		Directory:                   repoSettings.Directory,
		CompilerScript:              repoSettings.CompilerScript,
		PowerShellExecutable:        repoSettings.PowerShellExecutable,
		RepositoryUsername:          repoSettings.RepositoryUsername,
		RepositoryPassword:          repoSettings.RepositoryPassword,
		SecretCertificateFile:       config.SecretCertFile(),
		SecretCertificateThumbprint: config.SecretCertThumbprint(),
		ImportedCommit:              store.ImportedCommitMarker{DB: database},
		NodeFromImportedCommit:      rings,
	}, nil
}

// compileNodeFrom compiles the configuration of one node from the repository.
func compileNodeFrom(database *sql.DB, repoSettings store.ConfigurationRepoSettings, agentId, nodeName string) error {
	nodeTags, _ := store.GetLegacyCompilationTags(database, agentId)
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
	repoConfig, err := nodeRepoConfig(database, repoSettings)
	if err != nil {
		return err
	}
	// Node's CURRENT certificate (DER base64) used to encrypt the MOF
	// credentials. Empty if unavailable/stale (the compiler will then inject
	// no encrypted value, without breaking the compilation).
	certDER, _ := store.GetAgentCurrentCertificateDER(database, agentId)
	_, compileErr := service.RunConfigurationRepoSyncForNodeContext(repoConfig, configNames, nodeName, nodeTags, certDER, func(compiled []service.CompiledConfiguration) (int, error) {
		assignments := make(map[string]string, len(compiled)+1)
		assignments[strings.ToLower(strings.TrimSpace(nodeName))] = agentId
		for _, configuration := range compiled {
			assignments[strings.ToLower(strings.TrimSpace(configuration.Name))] = agentId
		}
		return store.ImportCompiledConfigurationsAndAssign(database, compiled, assignments)
	})
	return compileErr
}

// TriggerNodeRecompileAsync runs a node's compilation in the background and
// resets the needs_recompile flag to 0 on success. It holds no reference to the
// process-wide shared pool: the connection pool is injected by the caller
// (the handler that triggered the recompile), so a handler never reaches for a
// global database handle (OPT6/F24). The node may be compiled after the handler
// has already responded, so it runs on its own goroutine using the injected pool
// (which is safe: the pool is owned by the server and outlives a request).
func TriggerNodeRecompileAsync(dbConn *sql.DB, agentId, nodeName string) {
	recompileAsync(dbConn, agentId, nodeName, compileNodeConfig)
}

// compileForCertificate compiles a node whose certificate was replaced. A variable, so
// that the tests need neither a repository nor PowerShell.
var compileForCertificate = func(database *sql.DB, agentID, nodeName string) error {
	settings, err := store.GetConfigurationRepoSettings(database)
	if err != nil {
		return err
	}
	return compileNodeFrom(database, settings, agentID, nodeName)
}

// RecompileForCertificateAsync compiles a node again after its certificate was
// replaced: the credentials of its MOF are encrypted for the previous one. It does not
// depend on compile_configuration_on_node_registration, which is about new nodes.
// Without a repository there is nothing to compile from and needs_recompile stays set.
//
// It only acts when the node is marked needs_recompile and its new certificate is
// known. It reports whether a compilation was started.
func RecompileForCertificateAsync(dbConn *sql.DB, agentID string) bool {
	return recompileForCertificate(dbConn, agentID, false)
}

// recompileForCertificate is RecompileForCertificateAsync. With replaced, the caller saw
// the certificate change and the mark is not needed: a compilation of the same node
// that was already running clears it when it ends.
func recompileForCertificate(dbConn *sql.DB, agentID string, replaced bool) bool {
	var marked int
	var nodeName string
	found, err := store.QueryOptional(dbConn.QueryRow(`SELECT CAST(COALESCE(needs_recompile, 0) AS INT), COALESCE(node_name, '') FROM agents WHERE agent_id = ? AND deleted_at IS NULL`, agentID), &marked, &nodeName)
	if err != nil {
		logs.Errorf("[RECOMPILE] Error reading agent %s after its certificate was replaced: %v", agentID, err)
		return false
	}
	if !found || (marked == 0 && !replaced) || nodeName == "" {
		return false
	}
	if der, err := store.GetAgentCurrentCertificateDER(dbConn, agentID); err != nil || der == "" {
		return false // the node has not presented its new certificate yet
	}
	if settings, err := store.GetConfigurationRepoSettings(dbConn); err != nil || !repositoryConfigured(settings) {
		logs.Warnf("[RECOMPILE] The certificate of %s was replaced and no configuration repository is set: publish its MOF again if it has encrypted credentials", nodeName)
		return false
	}
	logs.Infof("[RECOMPILE] The certificate of %s was replaced: compiling its configuration again", nodeName)
	recompileAsync(dbConn, agentID, nodeName, compileForCertificate)
	return true
}

func recompileAsync(dbConn *sql.DB, agentId, nodeName string, compile func(*sql.DB, string, string) error) {
	finish := service.MarkNodeCompileStart(nodeName)
	go func() {
		defer finish()
		// Compilation is asynchronous: it may be triggered by a handler
		// that responds before the shared connection is still available
		// (and, in tests, after teardown has reset shared to nil).
		// We must not crash if the database is not (or no longer) accessible.
		if dbConn == nil {
			return
		}
		if err := compile(dbConn, agentId, nodeName); err != nil {
			logs.Errorf("[RECOMPILE] Compilation failed for %s: %v", nodeName, err)
			return
		}
		clearNeedsRecompile(dbConn, agentId)
		logs.Infof("[RECOMPILE] Compilation completed for %s", nodeName)
	}()
}

// clearNeedsRecompile records that a node's configuration is up to date. On error
// the flag stays set, so the node is compiled again.
func clearNeedsRecompile(dbConn *sql.DB, agentID string) {
	if _, err := dbConn.Exec(`UPDATE agents SET needs_recompile = 0 WHERE agent_id = ?`, agentID); err != nil {
		logs.Errorf("[RECOMPILE] Error clearing needs_recompile for %s: %v", agentID, err)
	}
}

// RecompileTarget identifies a node whose configuration must be recompiled, used
// by bulk operations that release several nodes from quarantine at once (F1).
type RecompileTarget struct {
	AgentID  string
	NodeName string
}

// TriggerNodeRecompilesAsync recompiles several nodes in a single background
// goroutine, sequentially, so a bulk tag operation that releases N nodes does not
// spawn N goroutines (F1). Compilation is already serialized by
// configurationRepoSyncMu. The pool is injected by the caller (OPT6/F24).
func TriggerNodeRecompilesAsync(dbConn *sql.DB, targets []RecompileTarget) {
	if len(targets) == 0 {
		return
	}
	go func() {
		if dbConn == nil {
			return
		}
		for _, t := range targets {
			finish := service.MarkNodeCompileStart(t.NodeName)
			if err := compileNodeConfig(dbConn, t.AgentID, t.NodeName); err != nil {
				logs.Errorf("[RECOMPILE] Compilation failed for %s: %v", t.NodeName, err)
				finish()
				continue
			}
			clearNeedsRecompile(dbConn, t.AgentID)
			logs.Infof("[RECOMPILE] Compilation completed for %s", t.NodeName)
			finish()
		}
	}()
}
