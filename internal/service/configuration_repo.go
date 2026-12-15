package service

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/openinfraops/powershell-dsc-pullserver/internal/logs"
	"sort"
)

const configurationCompileTimeout = 30 * time.Minute
const configurationGitSyncTimeout = 5 * time.Minute

var configurationRepoSyncMu sync.Mutex

type ConfigurationRepoConfig struct {
	URL                  string
	Branch               string
	Directory            string
	CompilerScript       string
	PowerShellExecutable string
	RepositoryUsername   string
	RepositoryPassword   string
	// SecretCertificateFile is the path to the public certificate (.cer) used
	// for secret encryption. If set, it is passed to the compiler script via
	// the -PublicKeyPath argument, and the SecretCertificateThumbprint is
	// exposed via the DSC_SECRET_CERT_THUMBPRINT environment variable so the
	// script can decrypt [Encrypted] values (Unprotect-CmsMessage).
	SecretCertificateFile       string
	SecretCertificateThumbprint string
	NodeContexts                []NodeCompilationContext
	// ResolveNodeContexts, if non-nil, is called to produce the compilation
	// contexts **only when the repository has changed** (i.e. when we are
	// actually going to compile). It lets the periodic worker avoid resolving
	// all node properties every cycle when, in the common "repository up to
	// date" case, no compilation is needed.
	// Takes precedence over NodeContexts when set.
	ResolveNodeContexts func() ([]NodeCompilationContext, error)
}

type NodeCompilationContext struct {
	NodeName string              `json:"node_name"`
	Tags     map[string][]string `json:"tags"`
	// CertificateDER is the node certificate (DER, base64) to use as the
	// CertificateFile in the ConfigurationData so that DSC encrypts the
	// credentials in the MOF. Empty if the node has no current certificate
	// stored (the caller must then not inject any credential).
	CertificateDER string `json:"certificate_der,omitempty"`
}

type CompiledConfiguration struct {
	Name string
	Path string
	Data []byte
}

func RunConfigurationRepoSync(config ConfigurationRepoConfig, process func([]CompiledConfiguration) (int, error)) (int, error) {
	return RunConfigurationRepoSyncForNames(config, nil, process)
}

func RunConfigurationRepoSyncForNames(config ConfigurationRepoConfig, names []string, process func([]CompiledConfiguration) (int, error)) (int, error) {
	return RunConfigurationRepoSyncForNode(config, names, "", process)
}

func RunConfigurationRepoSyncForNode(config ConfigurationRepoConfig, names []string, nodeName string, process func([]CompiledConfiguration) (int, error)) (int, error) {
	return RunConfigurationRepoSyncForNodeContext(config, names, nodeName, nil, "", process)
}

func RunConfigurationRepoSyncForNodeContext(config ConfigurationRepoConfig, names []string, nodeName string, tags map[string][]string, certDER string, process func([]CompiledConfiguration) (int, error)) (int, error) {
	configurationRepoSyncMu.Lock()
	defer configurationRepoSyncMu.Unlock()
	_ = logs.WriteLogFile("INFO [CONFIGURATION REPO] Sync and compile started")
	compiled, err := SyncAndCompileConfigurationsForNodeContext(config, names, nodeName, tags, certDER)
	if err != nil {
		_ = logs.WriteLogFile(fmt.Sprintf("ERROR [CONFIGURATION REPO] Sync or compilation failed: %v", err))
		return 0, err
	}
	if process == nil {
		return 0, fmt.Errorf("configuration importer is required")
	}
	_ = logs.WriteLogFile(fmt.Sprintf("INFO [CONFIGURATION REPO] Importing %d compiled MOF(s)", len(compiled)))
	changed, err := process(compiled)
	if err != nil {
		_ = logs.WriteLogFile(fmt.Sprintf("ERROR [CONFIGURATION REPO] Database import failed: %v", err))
		return 0, err
	}
	_ = logs.WriteLogFile(fmt.Sprintf("INFO [CONFIGURATION REPO] Sync completed; changed configurations=%d", changed))
	return changed, nil
}

// SyncAndCompileConfigurations updates a managed checkout and returns its generated MOFs.
func SyncAndCompileConfigurations(config ConfigurationRepoConfig) ([]CompiledConfiguration, error) {
	return SyncAndCompileConfigurationsForNames(config, nil)
}

func SyncAndCompileConfigurationsForNames(config ConfigurationRepoConfig, names []string) ([]CompiledConfiguration, error) {
	return SyncAndCompileConfigurationsForNode(config, names, "")
}

func SyncAndCompileConfigurationsForNode(config ConfigurationRepoConfig, names []string, nodeName string) ([]CompiledConfiguration, error) {
	return SyncAndCompileConfigurationsForNodeContext(config, names, nodeName, nil, "")
}

// ValidateConfigurationRepoURL returns an error unless the repository URL is a
// plain HTTPS URL. Repository credentials (HTTP BasicAuth) are sent to the
// repository host, and the fetched content (including the compiler script that
// is later executed) is trusted, so only HTTPS is accepted: an HTTP transport
// would let an on-path attacker capture the credential and substitute
// attacker-controlled refs/objects. Non-HTTPS schemes (http, ssh, git@..., file,
// ...) are rejected so an operator cannot silently configure an insecure or
// unsupported repository.
func ValidateConfigurationRepoURL(u string) error {
	if strings.TrimSpace(u) == "" {
		return fmt.Errorf("repository URL is empty")
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return fmt.Errorf("repository URL is invalid: %w", err)
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("repository URL must use HTTPS (got scheme %q); an HTTP or other non-HTTPS repository is not allowed because repository credentials are sent to the host and the fetched content is trusted", parsed.Scheme)
	}
	if parsed.Host == "" {
		return fmt.Errorf("repository URL must include a host")
	}
	return nil
}

func SyncAndCompileConfigurationsForNodeContext(config ConfigurationRepoConfig, names []string, nodeName string, tags map[string][]string, certDER string) ([]CompiledConfiguration, error) {
	if strings.TrimSpace(config.URL) == "" || strings.TrimSpace(config.Directory) == "" || strings.TrimSpace(config.CompilerScript) == "" {
		return nil, fmt.Errorf("repository URL, working directory, and compiler script are required")
	}
	// Enforce the transport boundary before any Git operation: only HTTPS is
	// allowed for the repository (see ValidateConfigurationRepoURL).
	if err := ValidateConfigurationRepoURL(config.URL); err != nil {
		return nil, err
	}
	if config.PowerShellExecutable == "" {
		config.PowerShellExecutable = "pwsh"
	}

	repoDir := config.Directory
	if !filepath.IsAbs(repoDir) {
		executable, err := os.Executable()
		if err != nil {
			return nil, err
		}
		repoDir = filepath.Join(filepath.Dir(executable), repoDir)
	}
	repoDir, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, err
	}
	_ = logs.WriteLogFile(fmt.Sprintf("INFO [CONFIGURATION REPO] Git sync started; branch=%q directory=%q", config.Branch, repoDir))
	if err := os.MkdirAll(filepath.Dir(repoDir), 0755); err != nil {
		return nil, err
	}
	gitContext, cancelGit := context.WithTimeout(context.Background(), configurationGitSyncTimeout)
	defer cancelGit()
	gitChanged, err := syncGitRepositoryContext(gitContext, repoDir, config.URL, config.Branch, config.RepositoryUsername, config.RepositoryPassword)
	if err != nil {
		return nil, err
	}
	_ = logs.WriteLogFile("INFO [CONFIGURATION REPO] Git sync completed")
	if !gitChanged && nodeName == "" && len(tags) == 0 {
		_ = logs.WriteLogFile("INFO [CONFIGURATION REPO] Git repository is up to date; skipping compilation")
		return []CompiledConfiguration{}, nil
	}
	_ = logs.WriteLogFile("INFO [CONFIGURATION REPO] PowerShell compilation starting")

	script := config.CompilerScript
	if !filepath.IsAbs(script) {
		script = filepath.Join(repoDir, script)
	}
	if _, err := os.Stat(script); err != nil {
		return nil, fmt.Errorf("compiler script unavailable: %w", err)
	}
	outputDir, err := os.MkdirTemp("", "dsc-compiled-mofs-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(outputDir)

	ctx, cancel := context.WithTimeout(context.Background(), configurationCompileTimeout)
	defer cancel()
	// The compiler is invoked directly (exec.CommandContext with an argv slice),
	// NOT through a shell (no cmd.exe / sh), so no shell-metacharacter injection
	// is possible. User-controlled data (the requested configuration names) is
	// never placed on the command line: it is carried inside the node-context
	// JSON file (see writeNodeCompilationContext), which the compiler reads via
	// -NodeContextPath. Every other argument is a static flag or a
	// server-generated path (script, repoDir, outputDir, contextPath).
	args := []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-SourcePath", repoDir, "-OutputPath", outputDir}
	nodeContexts := append([]NodeCompilationContext(nil), config.NodeContexts...)
	if config.ResolveNodeContexts != nil {
		resolved, err := config.ResolveNodeContexts()
		if err != nil {
			return nil, err
		}
		nodeContexts = append(nodeContexts, resolved...)
	}
	if nodeName != "" || len(tags) > 0 || certDER != "" {
		nodeContexts = append(nodeContexts, NodeCompilationContext{NodeName: nodeName, Tags: tags, CertificateDER: certDER})
	}
	// The node-context file carries the requested configuration names (plus any
	// node context). It is written whenever we have names or node contexts, so
	// user input stays off the command line. If only names are given (no node
	// context), the JSON still contains configuration_names and the compiler
	// uses those (equivalent to the previous -ConfigurationNamesJson, but via a
	// file instead of argv).
	if len(nodeContexts) > 0 || len(names) > 0 {
		contextPath, err := writeNodeCompilationContext(nodeContexts, names)
		if err != nil {
			return nil, err
		}
		defer os.Remove(contextPath)
		args = append(args, "-NodeContextPath", contextPath)
	}
	// Secret encryption key: the public certificate is passed as a visible
	// argument (user request), while the private certificate thumbprint
	// (installed in the LocalMachine "My" store) is passed via an environment
	// variable so the script can decrypt [Encrypted] values
	// (Unprotect-CmsMessage). No secret is exposed in the process command line.
	secretArgs, secretEnv := secretKeyCommandExtras(config)
	args = append(args, secretArgs...)
	// SAST (Aikido #nosec): command-injection flagged on the line below is NOT
	// applicable. exec.CommandContext is invoked with an argv slice, so the
	// process is spawned directly (CreateProcess/execve) with no sh/cmd shell;
	// shell metacharacters are therefore never interpreted. No user-controlled
	// data is placed on the command line (names/nodes/tags travel via the JSON
	// -NodeContextPath file, see writeNodeCompilationContext), and
	// PowerShellExecutable is a server-admin configuration value (default "pwsh"),
	// not attacker input. Kept as documentational suppression; see Aikido.
	// nosec
	cmd := exec.CommandContext(ctx, config.PowerShellExecutable, args...)
	cmd.Dir = repoDir
	// Only an explicit allowlist of runtime variables is passed to the
	// compiler. The parent environment is NOT inherited (it is replaced even
	// when secretEnv is empty), so repository-controlled compiler code cannot
	// read application secrets such as JWT_SECRET via $env:NAME. The DSC secret
	// thumbprint (secretEnv), when configured, is still supplied.
	cmd.Env = buildCompilerEnvironment(secretEnv)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open PowerShell stdout: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("open PowerShell stderr: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start PowerShell compilation: %w", err)
	}
	var outputMu sync.Mutex
	var output strings.Builder
	var outputReaders sync.WaitGroup
	streamOutput := func(name string, stream io.ReadCloser) {
		defer outputReaders.Done()
		scanner := bufio.NewScanner(stream)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			outputMu.Lock()
			output.WriteString(line)
			output.WriteByte('\n')
			outputMu.Unlock()
			_ = logs.WriteLogFile(fmt.Sprintf("INFO [CONFIGURATION REPO] PowerShell %s: %s", name, line))
		}
		if scanErr := scanner.Err(); scanErr != nil {
			_ = logs.WriteLogFile(fmt.Sprintf("ERROR [CONFIGURATION REPO] Reading PowerShell %s: %v", name, scanErr))
		}
	}
	outputReaders.Add(2)
	go streamOutput("stdout", stdout)
	go streamOutput("stderr", stderr)
	stopHeartbeat := make(chan struct{})
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_ = logs.WriteLogFile("INFO [CONFIGURATION REPO] PowerShell compilation still running")
			case <-stopHeartbeat:
				return
			}
		}
	}()
	compileStarted := time.Now()
	outputReaders.Wait()
	err = cmd.Wait()
	close(stopHeartbeat)
	<-heartbeatDone
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("PowerShell compilation timed out after %s", configurationCompileTimeout)
		}
		return nil, fmt.Errorf("PowerShell compilation failed: %w: %s", err, strings.TrimSpace(output.String()))
	}
	_ = logs.WriteLogFile(fmt.Sprintf("INFO [CONFIGURATION REPO] PowerShell compilation completed in %s", time.Since(compileStarted).Round(time.Second)))

	compiled := make([]CompiledConfiguration, 0)
	err = filepath.WalkDir(outputDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".mof") {
			return nil
		}
		// #nosec G122 -- walking the freshly-compiled outputDir, created by the
		// server for this compilation and not attacker-controlled.
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(data) == 0 {
			return fmt.Errorf("compiled MOF is empty: %s", entry.Name())
		}
		compiled = append(compiled, CompiledConfiguration{
			Name: strings.ToLower(strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))),
			Path: path,
			Data: data,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(compiled) == 0 {
		return nil, fmt.Errorf("compiler produced no MOF files")
	}
	sort.Slice(compiled, func(i, j int) bool { return compiled[i].Name < compiled[j].Name })
	for i := 1; i < len(compiled); i++ {
		if compiled[i-1].Name == compiled[i].Name {
			return nil, fmt.Errorf("multiple MOF files map to configuration name %q", compiled[i].Name)
		}
	}
	return compiled, nil
}

func writeNodeCompilationContext(nodes []NodeCompilationContext, names []string) (string, error) {
	contextData := struct {
		NodeName           string                   `json:"node_name,omitempty"`
		ConfigurationNames []string                 `json:"configuration_names"`
		Tags               map[string][]string      `json:"tags,omitempty"`
		CertificateDER     string                   `json:"certificate_der,omitempty"`
		Nodes              []NodeCompilationContext `json:"nodes,omitempty"`
	}{ConfigurationNames: names, Nodes: nodes}
	if len(nodes) == 1 {
		contextData.NodeName = nodes[0].NodeName
		contextData.Tags = nodes[0].Tags
		contextData.CertificateDER = nodes[0].CertificateDER
		contextData.Nodes = nil
	}
	data, err := json.Marshal(contextData)
	if err != nil {
		return "", err
	}
	file, err := os.CreateTemp("", "dsc-node-context-*.json")
	if err != nil {
		return "", err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(file.Name())
		return "", err
	}
	if err := file.Close(); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// secretKeyCommandExtras produces the additional arguments and environment
// variables to provide to the compiler script for decrypting [Encrypted]
// secrets. The public certificate is passed as a visible argument; the
// environment variable carries only the thumbprint (never the private key),
// since the private certificate is already installed in the LocalMachine "My"
// store.
func secretKeyCommandExtras(config ConfigurationRepoConfig) (extraArgs []string, envVars []string) {
	if config.SecretCertificateFile != "" {
		extraArgs = append(extraArgs, "-PublicKeyPath", config.SecretCertificateFile)
	}
	if config.SecretCertificateThumbprint != "" {
		envVars = append(envVars, "DSC_SECRET_CERT_THUMBPRINT="+config.SecretCertificateThumbprint)
	}
	return extraArgs, envVars
}

// compilerEnvironmentAllowlist lists the process variables that the compiler
// subprocess legitimately needs in order to run PowerShell on Windows (and, for
// macOS/Linux pwsh hosts, the locale variables). Every other variable in the
// parent environment — including application secrets such as JWT_SECRET,
// database connection strings, SAML secrets and repository credentials — is
// deliberately withheld so that repository-controlled compiler code cannot read
// it through $env:NAME.
var compilerEnvironmentAllowlist = map[string]struct{}{
	"SYSTEMROOT":                  {},
	"windir":                      {},
	"ComSpec":                     {},
	"PATH":                        {},
	"PATHEXT":                     {},
	"TEMP":                        {},
	"TMP":                         {},
	"TMPDIR":                      {},
	"NUMBER_OF_PROCESSORS":        {},
	"PROCESSOR_ARCHITECTURE":      {},
	"PROCESSOR_IDENTIFIER":        {},
	"OS":                          {},
	"USERNAME":                    {},
	"USERPROFILE":                 {},
	"HOMEDRIVE":                   {},
	"HOMEPATH":                    {},
	"APPDATA":                     {},
	"LOCALAPPDATA":                {},
	"ProgramFiles":                {},
	"ProgramFiles(x86)":           {},
	"ProgramData":                 {},
	"ProgramW6432":                {},
	"PSModulePath":                {},
	"POWERSHELL_TELEMETRY_OPTOUT": {},
	"LANG":                        {},
	"LC_ALL":                      {},
	"LANGUAGE":                    {},
}

// buildCompilerEnvironment returns an explicit, allowlisted environment for the
// compiler subprocess. It copies from the current process environment only the
// runtime variables the PowerShell host needs, then appends the DSC-specific
// variables (secretEnv). It never falls back to inheriting the parent
// environment, so secrets present in os.Environ() cannot reach repo-controlled
// compiler code.
func buildCompilerEnvironment(secretEnv []string) []string {
	return sanitizedCompilerEnvironment(os.Environ(), secretEnv)
}

// sanitizedCompilerEnvironment applies the allowlist to a supplied parent
// environment and appends the DSC-specific variables. It is separated from
// buildCompilerEnvironment so the filtering rule can be tested deterministically
// without depending on the current process environment.
func sanitizedCompilerEnvironment(parentEnv, secretEnv []string) []string {
	env := make([]string, 0, len(parentEnv)+len(secretEnv))
	for _, kv := range parentEnv {
		key := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			key = kv[:i]
		}
		if _, ok := compilerEnvironmentAllowlist[key]; ok {
			env = append(env, kv)
		}
	}
	env = append(env, secretEnv...)
	return env
}

func SyncGitRepository(repoDir, repositoryURL, branch string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), configurationGitSyncTimeout)
	defer cancel()
	return syncGitRepositoryContext(ctx, repoDir, repositoryURL, branch, "", "")
}

// gitAuthMethod returns the HTTP authentication to use for go-git. If explicit
// credentials are provided, they take precedence over any token embedded in the
// URL. Otherwise it returns nil (go-git will fall back to the URL userinfo).
func gitAuthMethod(username, password string) transport.AuthMethod {
	if username == "" && password == "" {
		return nil
	}
	return &http.BasicAuth{Username: username, Password: password}
}

func syncGitRepositoryContext(ctx context.Context, repoDir, repositoryURL, branch, username, password string) (bool, error) {
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); os.IsNotExist(err) {
		if _, dirErr := os.Stat(repoDir); dirErr == nil {
			entries, readErr := os.ReadDir(repoDir)
			if readErr != nil {
				return false, readErr
			}
			if len(entries) != 0 {
				return false, fmt.Errorf("repository directory is not empty and is not a git checkout")
			}
		} else if !os.IsNotExist(dirErr) {
			return false, fmt.Errorf("inspect repository directory: %w", dirErr)
		}
		cloneOptions := &git.CloneOptions{URL: repositoryURL, Progress: nil, Auth: gitAuthMethod(username, password)}
		if branch != "" {
			cloneOptions.ReferenceName = plumbing.NewBranchReferenceName(branch)
			cloneOptions.SingleBranch = true
		}
		if _, err := git.PlainCloneContext(ctx, repoDir, false, cloneOptions); err != nil {
			return false, fmt.Errorf("git clone failed: %w", err)
		}
		return true, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect repository directory: %w", err)
	}

	repository, err := git.PlainOpen(repoDir)
	if err != nil {
		return false, fmt.Errorf("open git checkout: %w", err)
	}
	remote, err := repository.Remote("origin")
	if err != nil {
		return false, fmt.Errorf("open git origin: %w", err)
	}
	if len(remote.Config().URLs) == 0 || remote.Config().URLs[0] != repositoryURL {
		return false, fmt.Errorf("repository origin does not match configured URL")
	}

	if branch == "" {
		head, err := repository.Head()
		if err != nil {
			return false, fmt.Errorf("resolve checked-out branch: %w", err)
		}
		if !head.Name().IsBranch() {
			return false, fmt.Errorf("repository is in detached HEAD state and no branch is configured")
		}
		branch = head.Name().Short()
	}

	branchRef := plumbing.NewBranchReferenceName(branch)
	worktree, err := repository.Worktree()
	if err != nil {
		return false, err
	}
	if err := worktree.Checkout(&git.CheckoutOptions{Branch: branchRef, Keep: true}); err != nil {
		return false, fmt.Errorf("checkout branch %q: %w", branch, err)
	}
	if err := remote.FetchContext(ctx, &git.FetchOptions{RefSpecs: []config.RefSpec{config.RefSpec("+refs/heads/" + branch + ":refs/remotes/origin/" + branch)}, Prune: true, Auth: gitAuthMethod(username, password)}); err != nil && err != git.NoErrAlreadyUpToDate && err != transport.ErrEmptyRemoteRepository {
		return false, fmt.Errorf("fetch branch %q: %w", branch, err)
	}
	remoteRef, err := repository.Reference(plumbing.NewRemoteReferenceName("origin", branch), true)
	if err != nil {
		return false, fmt.Errorf("resolve remote branch %q: %w", branch, err)
	}
	head, err := repository.Head()
	if err != nil {
		return false, fmt.Errorf("resolve local HEAD: %w", err)
	}
	if head.Hash() == remoteRef.Hash() {
		return false, nil
	}
	if err := worktree.PullContext(ctx, &git.PullOptions{RemoteName: "origin", ReferenceName: branchRef, SingleBranch: true, Force: false, Auth: gitAuthMethod(username, password)}); err != nil && err != git.NoErrAlreadyUpToDate {
		return false, fmt.Errorf("fast-forward branch %q: %w", branch, err)
	}
	return true, nil
}
