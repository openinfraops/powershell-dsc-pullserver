package dsc

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/config"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/platform/logs"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/service"
	store "github.com/openinfraops/powershell-dsc-pullserver/internal/store"
)

// ErrNoRepository is returned when there is no configuration repository to compile from.
var ErrNoRepository = errors.New("no configuration repository is set")

// errCompilationOff means that nothing was compiled, because the server is not set to
// compile without a request. It is not a failure, and the node stays marked.
var errCompilationOff = errors.New("compile_configuration_on_node_registration is off")

// ActiveNodeHasNameMessage is the reason given when a pre-enrolment is not compiled.
const ActiveNodeHasNameMessage = "an active node already has the name of this pre-enrolment"

// errActiveNodeHasName means that a pre-enrolment was not compiled: its MOF would replace the
// one of the active node that has its name (#139). It is not a failure.
var errActiveNodeHasName = errors.New(ActiveNodeHasNameMessage)

// errPreEnrolmentGone means that a pre-enrolment was not compiled, or that its MOF was not
// published, because the node registered, or was deleted, in the meantime. It is not a
// failure: the registration compiles the node for its certificate (#137).
var errPreEnrolmentGone = errors.New("the pre-enrolment no longer waits")

// PreEnrolmentLeftOut reports whether a pre-enrolment is not compiled because an active
// node has its name (#139).
func PreEnrolmentLeftOut(database *sql.DB, agentID, nodeName string) (bool, error) {
	if !store.IsPreEnrolment(agentID) {
		return false, nil
	}
	active, err := store.HasActiveNode(database, nodeName)
	if err != nil {
		return false, fmt.Errorf("look for an active node named %s: %w", nodeName, err)
	}
	return active, nil
}

// checkPreEnrolment tells whether the MOF of a node can be published under its name. Only
// a pre-enrolment can be refused.
func checkPreEnrolment(database *sql.DB, agentID, nodeName string) error {
	if !store.IsPreEnrolment(agentID) {
		return nil
	}
	var waiting int
	if err := database.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id = ? AND deleted_at IS NULL`, agentID).Scan(&waiting); err != nil {
		return fmt.Errorf("look for the pre-enrolment of %s: %w", nodeName, err)
	}
	if waiting == 0 {
		return errPreEnrolmentGone
	}
	leftOut, err := PreEnrolmentLeftOut(database, agentID, nodeName)
	if err != nil {
		return err
	}
	if leftOut {
		return errActiveNodeHasName
	}
	return nil
}

// compileNodeConfig compiles a node that nobody asked to compile (enrolment, release
// from quarantine, return from the trash), when the server is set to do so.
func compileNodeConfig(database *sql.DB, agentId, nodeName string) error {
	repoSettings, err := repositorySettings(database)
	if err != nil {
		return err
	}
	if !repoSettings.CompileOnNodeRegistration {
		return errCompilationOff
	}
	return compileNodeFrom(database, repoSettings, agentId, nodeName, compileAsked)
}

// repositorySettings returns the settings of the configuration repository, or
// ErrNoRepository when they are not complete.
func repositorySettings(database *sql.DB) (store.ConfigurationRepoSettings, error) {
	settings, err := store.GetConfigurationRepoSettings(database)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !repositoryConfigured(settings)) {
		return settings, ErrNoRepository
	}
	if err != nil {
		return settings, fmt.Errorf("read the settings of the configuration repository: %w", err)
	}
	return settings, nil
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

// syncNode compiles one node from the repository. A variable, so that a test can give the
// MOF without a repository nor PowerShell.
var syncNode = service.RunConfigurationRepoSyncForNodeContext

// nodeInputs is what the compiler needs to know about a node.
type nodeInputs struct {
	configNames []string
	tags        map[string][]string
	// certificate is the CURRENT certificate of the node (DER, base64), used to encrypt the
	// credentials of the MOF. It is empty when it is not known or no longer valid: the
	// compiler then adds no encrypted value.
	certificate string
}

// readNodeInputs returns an error when something cannot be read: a MOF compiled without the
// tags or the certificate of the node would be published as the right one.
func readNodeInputs(database *sql.DB, agentID, nodeName string) (in nodeInputs, err error) {
	if in.tags, err = store.GetLegacyCompilationTags(database, agentID); err != nil {
		return in, fmt.Errorf("read the tags of %s: %w", nodeName, err)
	}
	if in.configNames, err = linkedConfigurations(database, agentID); err != nil {
		return in, fmt.Errorf("read the configurations of %s: %w", nodeName, err)
	}
	if len(in.configNames) == 0 {
		in.configNames = []string{nodeName}
	}
	in.certificate, err = store.GetAgentCurrentCertificateDER(database, agentID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return in, fmt.Errorf("read the certificate of %s: %w", nodeName, err)
	}
	return in, nil
}

func linkedConfigurations(database *sql.DB, agentID string) (names []string, err error) {
	rows, err := database.Query(`SELECT configuration_name FROM agent_configurations WHERE agent_id = ?`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names, rows.Err()
}

// compileReason tells why a node is compiled: it decides what happens to the approval of
// its ring.
type compileReason int

const (
	compileAsked       compileReason = iota // nothing special
	compileJoining                          // first MOF of a pre-enrolled node that registers
	compileCertificate                      // the certificate of the node was replaced
)

// compileNodeFrom compiles the configuration of one node from the repository.
func compileNodeFrom(database *sql.DB, repoSettings store.ConfigurationRepoSettings, agentId, nodeName string, reason compileReason) error {
	if err := checkPreEnrolment(database, agentId, nodeName); err != nil {
		return err
	}
	repoConfig, err := nodeRepoConfig(database, repoSettings)
	if err != nil {
		return err
	}
	in, err := readNodeInputs(database, agentId, nodeName)
	if err != nil {
		return err
	}
	if reason == compileCertificate {
		// The same version for another certificate: the target can be older than the last
		// commit, when an administrator went back to it.
		commit, err := store.TargetCommit(database, in.configNames)
		if err != nil {
			return err
		}
		if commit != "" {
			repoConfig.NodeFromImportedCommit = true
			repoConfig.ImportedCommit = fixedCommit(commit)
		}
	}
	_, compileErr := syncNode(repoConfig, in.configNames, nodeName, in.tags, in.certificate, func(compiled []service.CompiledConfiguration) (int, error) {
		// Again: the node can register during its compilation, which lasts.
		if err := checkPreEnrolment(database, agentId, nodeName); err != nil {
			return 0, err
		}
		assignments := make(map[string]string, len(compiled)+1)
		assignments[strings.ToLower(strings.TrimSpace(nodeName))] = agentId
		for _, configuration := range compiled {
			assignments[strings.ToLower(strings.TrimSpace(configuration.Name))] = agentId
		}
		switch reason {
		case compileJoining:
			return store.ImportFirstConfigurations(database, compiled, assignments, agentId)
		case compileCertificate:
			return store.ImportForNewCertificate(database, compiled, assignments, agentId)
		}
		return store.ImportCompiledConfigurationsAndAssign(database, compiled, assignments)
	})
	return compileErr
}

// TriggerNodeRecompileAsync compiles a node in the background, when the server is set to
// compile without a request (see compileNodeConfig), and clears its needs_recompile flag.
// When nothing is compiled, the flag stays set.
//
// It holds no reference to the process-wide shared pool: the connection pool is injected
// by the caller, so a handler never reaches for a global database handle (OPT6/F24). The
// node may be compiled after the handler has already responded, so it runs on its own
// goroutine using the injected pool (which is safe: the pool is owned by the server and
// outlives a request).
func TriggerNodeRecompileAsync(dbConn *sql.DB, agentId, nodeName string) {
	recompileAsync(dbConn, agentId, nodeName, compileNodeConfig)
}

// compileNow compiles a node whatever compile_configuration_on_node_registration is: its
// certificate was replaced, or an administrator asked for it. A variable, so that the
// tests need neither a repository nor PowerShell.
var compileNow = func(database *sql.DB, agentID, nodeName string, reason compileReason) error {
	settings, err := store.GetConfigurationRepoSettings(database)
	if err != nil {
		return err
	}
	err = compileNodeFrom(database, settings, agentID, nodeName, reason)
	if reason == compileCertificate {
		// Also when the target does not compile: the version that runs can be another one.
		reencryptRunningVersion(database, settings, agentID, nodeName, err == nil)
	}
	return err
}

// compileFor is compileNow for a given reason.
func compileFor(reason compileReason) func(*sql.DB, string, string) error {
	return func(database *sql.DB, agentID, nodeName string) error {
		return compileNow(database, agentID, nodeName, reason)
	}
}

// RecompileNodes compiles nodes in the background, because an administrator asked for it.
// The nodes are marked needs_recompile first: the mark tells whether the compilation is
// done, and stays set when it fails. Nothing is started, and an error is returned, when
// there is no repository to compile from. A pre-enrolment whose name is held by an active
// node is not marked and not compiled.
func RecompileNodes(dbConn *sql.DB, targets []RecompileTarget) error {
	if _, err := repositorySettings(dbConn); err != nil {
		return err
	}
	started := make([]RecompileTarget, 0, len(targets))
	for _, t := range targets {
		leftOut, err := PreEnrolmentLeftOut(dbConn, t.AgentID, t.NodeName)
		if err != nil {
			return err
		}
		if leftOut {
			logs.Infof("[RECOMPILE] %s was not compiled: %v", t.NodeName, errActiveNodeHasName)
			continue
		}
		if _, err := dbConn.Exec(`UPDATE agents SET needs_recompile = 1 WHERE agent_id = ?`, t.AgentID); err != nil {
			return fmt.Errorf("mark node %s: %w", t.AgentID, err)
		}
		started = append(started, t)
	}
	if len(started) == 1 {
		recompileAsync(dbConn, started[0].AgentID, started[0].NodeName, compileFor(compileAsked))
	} else if len(started) > 1 {
		recompileAllAsync(dbConn, started, compileFor(compileAsked))
	}
	return nil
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
	return recompileWith(dbConn, agentID, replaced, compileFor(compileCertificate))
}

func recompileWith(dbConn *sql.DB, agentID string, replaced bool, compile func(*sql.DB, string, string) error) bool {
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
	recompileAsync(dbConn, agentID, nodeName, compile)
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
		compileAndClear(dbConn, agentId, nodeName, compile)
	}()
}

// compileAndClear compiles a node, and clears its mark only when it was compiled (#7).
func compileAndClear(dbConn *sql.DB, agentID, nodeName string, compile func(*sql.DB, string, string) error) {
	switch err := compile(dbConn, agentID, nodeName); {
	case err == nil:
		clearNeedsRecompile(dbConn, agentID)
		logs.Infof("[RECOMPILE] Compilation completed for %s", nodeName)
	case errors.Is(err, errCompilationOff), errors.Is(err, ErrNoRepository), errors.Is(err, errActiveNodeHasName), errors.Is(err, errPreEnrolmentGone):
		logs.Infof("[RECOMPILE] %s was not compiled: %v", nodeName, err)
	default:
		logs.Errorf("[RECOMPILE] Compilation failed for %s: %v", nodeName, err)
	}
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
// configurationRepoSlot. The pool is injected by the caller (OPT6/F24).
func TriggerNodeRecompilesAsync(dbConn *sql.DB, targets []RecompileTarget) {
	recompileAllAsync(dbConn, targets, compileNodeConfig)
}

func recompileAllAsync(dbConn *sql.DB, targets []RecompileTarget, compile func(*sql.DB, string, string) error) {
	if len(targets) == 0 {
		return
	}
	go func() {
		if dbConn == nil {
			return
		}
		for _, t := range targets {
			finish := service.MarkNodeCompileStart(t.NodeName)
			compileAndClear(dbConn, t.AgentID, t.NodeName, compile)
			finish()
		}
	}()
}
