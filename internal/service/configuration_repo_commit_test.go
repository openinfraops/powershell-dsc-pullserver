package service

import (
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

// memoryCommit is an ImportedCommitStore kept in memory.
type memoryCommit struct {
	commit string
	known  bool
}

func (m *memoryCommit) Get() (string, bool, error) { return m.commit, m.known, nil }
func (m *memoryCommit) Set(c string) error         { m.commit, m.known = c, true; return nil }

// repoLab is an HTTPS Git repository with a stand-in compiler: it writes one MOF
// per node of the context, holding the version found in the repository.
type repoLab struct {
	t         *testing.T
	src       string
	failFlag  string
	cfg       ConfigurationRepoConfig
	marker    *memoryCommit
	published map[string]string
}

func newRepoLab(t *testing.T) *repoLab {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in compiler is a shell script")
	}
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skipf("git is not available: %v", err)
	}
	backend := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skipf("git-http-backend is not available: %v", err)
	}
	root := t.TempDir()
	l := &repoLab{t: t, src: filepath.Join(root, "cfg"), failFlag: filepath.Join(root, "FAIL"), marker: &memoryCommit{}, published: map[string]string{}}
	if err := os.MkdirAll(l.src, 0o755); err != nil {
		t.Fatal(err)
	}
	l.git("init", "-q", "-b", "main")
	l.git("config", "user.email", "test@example.invalid")
	l.git("config", "user.name", "test")
	l.write(filepath.Join(l.src, "compile.ps1"), "stand-in", 0o644)
	l.commit("v1")

	compiler := filepath.Join(root, "compiler")
	l.write(compiler, `#!/bin/sh
[ -f "`+l.failFlag+`" ] && exit 1
while [ $# -gt 0 ]; do
  case "$1" in -SourcePath) S=$2;; -OutputPath) O=$2;; -NodeContextPath) C=$2;; esac
  shift
done
for n in $(grep -o '"node_name":"[^"]*' "$C" | cut -d'"' -f4); do cp "$S/version" "$O/$n.mof"; done
`, 0o755)

	srv := httptest.NewTLSServer(&cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}})
	t.Cleanup(srv.Close)
	previous := client.Protocols["https"]
	client.InstallProtocol("https", githttp.NewClient(srv.Client()))
	t.Cleanup(func() { client.InstallProtocol("https", previous) })

	l.cfg = ConfigurationRepoConfig{
		URL: srv.URL + "/cfg/.git", Branch: "main", Directory: filepath.Join(root, "checkout"),
		CompilerScript: "compile.ps1", PowerShellExecutable: compiler, ImportedCommit: l.marker,
		NodeContexts: []NodeCompilationContext{{NodeName: "a"}, {NodeName: "b"}},
	}
	return l
}

func (l *repoLab) write(path, content string, mode os.FileMode) {
	l.t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		l.t.Fatal(err)
	}
}

func (l *repoLab) git(args ...string) {
	l.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = l.src
	if out, err := cmd.CombinedOutput(); err != nil {
		l.t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func (l *repoLab) commit(version string) {
	l.t.Helper()
	l.write(filepath.Join(l.src, "version"), version, 0o644)
	l.git("add", ".")
	l.git("commit", "-qm", version)
}

func (l *repoLab) publish(compiled []CompiledConfiguration) (int, error) {
	for _, c := range compiled {
		l.published[c.Name] = string(c.Data)
	}
	return len(compiled), nil
}

func (l *repoLab) sync() (int, error) { return RunConfigurationRepoSync(l.cfg, l.publish) }

func (l *repoLab) expect(a, b string) {
	l.t.Helper()
	if l.published["a"] != a || l.published["b"] != b {
		l.t.Fatalf("published versions = %v, want a=%s b=%s", l.published, a, b)
	}
}

// TestSync_SingleNodeCompileDoesNotSettleTheCommit verifies that the other nodes
// still receive a commit that a single-node compile has already fetched.
func TestSync_SingleNodeCompileDoesNotSettleTheCommit(t *testing.T) {
	l := newRepoLab(t)
	if _, err := l.sync(); err != nil {
		t.Fatal(err)
	}
	l.expect("v1", "v1")

	l.commit("v2")
	one := l.cfg
	one.NodeContexts = nil
	if _, err := RunConfigurationRepoSyncForNodeContext(one, []string{"a"}, "a", map[string][]string{}, "", l.publish); err != nil {
		t.Fatal(err)
	}
	l.expect("v2", "v1")

	if _, err := l.sync(); err != nil {
		t.Fatal(err)
	}
	l.expect("v2", "v2")
	if n, err := l.sync(); err != nil || n != 0 {
		t.Fatalf("a settled commit must not be compiled again: changed=%d err=%v", n, err)
	}
}

// TestSync_FailedCompileIsRetried verifies that a commit whose compilation failed
// is published once the compiler works again, including the very first one.
func TestSync_FailedCompileIsRetried(t *testing.T) {
	l := newRepoLab(t)
	for _, version := range []string{"v1", "v2"} {
		if version != "v1" {
			l.commit(version)
		}
		l.write(l.failFlag, "", 0o644)
		if _, err := l.sync(); err == nil {
			t.Fatalf("%s: the compiler failure must be reported", version)
		}
		if err := os.Remove(l.failFlag); err != nil {
			t.Fatal(err)
		}
		if _, err := l.sync(); err != nil {
			t.Fatal(err)
		}
		l.expect(version, version)
	}
}

// TestSync_ExistingCheckoutIsAdopted verifies that a server upgraded with an up to
// date checkout does not republish everything, and still follows new commits.
func TestSync_ExistingCheckoutIsAdopted(t *testing.T) {
	l := newRepoLab(t)
	if _, err := l.sync(); err != nil {
		t.Fatal(err)
	}
	*l.marker = memoryCommit{}
	if n, err := l.sync(); err != nil || n != 0 {
		t.Fatalf("existing checkout: changed=%d err=%v, want 0", n, err)
	}
	l.commit("v2")
	if _, err := l.sync(); err != nil {
		t.Fatal(err)
	}
	l.expect("v2", "v2")
}
