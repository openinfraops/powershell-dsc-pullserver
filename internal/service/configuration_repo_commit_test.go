package service

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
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
	commits   map[string]string                   // commit given with each MOF
	holdFlag  string                              // while this file exists, the compiler never ends
	onGit     atomic.Pointer[func(*http.Request)] // called at each request of Git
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
	l := &repoLab{t: t, src: filepath.Join(root, "cfg"), failFlag: filepath.Join(root, "FAIL"), holdFlag: filepath.Join(root, "HOLD"), marker: &memoryCommit{}, published: map[string]string{}, commits: map[string]string{}}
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
[ -f "`+l.holdFlag+`" ] && { sleep 60 & echo $! > "`+l.holdFlag+`.child"; wait; }
while [ $# -gt 0 ]; do
  case "$1" in -SourcePath) S=$2;; -OutputPath) O=$2;; -NodeContextPath) C=$2;; esac
  shift
done
for n in $(grep -o '"node_name":"[^"]*' "$C" | cut -d'"' -f4); do cp "$S/version" "$O/$n.mof"; done
`, 0o755)

	gitServer := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hook := l.onGit.Load(); hook != nil {
			(*hook)(r)
		}
		gitServer.ServeHTTP(w, r)
	}))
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
		l.commits[c.Name] = c.Commit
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
// still receive a commit that a single-node compile has already fetched. Without
// deployment rings, that compile takes the latest commit.
func TestSync_SingleNodeCompileDoesNotSettleTheCommit(t *testing.T) {
	l := newRepoLab(t)
	if _, err := l.sync(); err != nil {
		t.Fatal(err)
	}
	l.expect("v1", "v1")
	v1 := l.marker.commit

	l.commit("v2")
	one := l.cfg
	one.NodeContexts = nil
	if _, err := RunConfigurationRepoSyncForNodeContext(one, []string{"a"}, "a", map[string][]string{}, "", l.publish); err != nil {
		t.Fatal(err)
	}
	l.expect("v2", "v1")
	if l.commits["a"] == "" || l.commits["a"] == v1 || l.commits["b"] != v1 {
		t.Errorf("commits of the MOFs = %v, first commit %s", l.commits, v1)
	}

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

// compileOne compiles the node a alone, as on a server with deployment rings.
func (l *repoLab) compileOne() error {
	one := l.cfg
	one.NodeContexts = nil
	one.NodeFromImportedCommit = true
	_, err := RunConfigurationRepoSyncForNodeContext(one, []string{"a"}, "a", map[string][]string{}, "", l.publish)
	return err
}

func (l *repoLab) mustCompileOne(want string) {
	l.t.Helper()
	delete(l.published, "a")
	if err := l.compileOne(); err != nil {
		l.t.Fatal(err)
	}
	if got := l.published["a"]; got != want {
		l.t.Fatalf("node compiled from %q, want %s", got, want)
	}
}

func (l *repoLab) mustSync() {
	l.t.Helper()
	if _, err := l.sync(); err != nil {
		l.t.Fatal(err)
	}
}

// TestCompileOne_IgnoresAPushedCommit verifies that a node compiled alone does not get
// a commit before the synchronisation, which still publishes it for every node (#53).
func TestCompileOne_IgnoresAPushedCommit(t *testing.T) {
	l := newRepoLab(t)
	l.mustSync()
	l.commit("v2")
	l.mustCompileOne("v1")
	l.mustSync()
	l.expect("v2", "v2")
	l.mustCompileOne("v2")
}

// TestCompileOne_WhenTheCheckoutIsAhead verifies the same after an import that failed:
// the local copy already holds the new commit. It must be left untouched.
func TestCompileOne_WhenTheCheckoutIsAhead(t *testing.T) {
	l := newRepoLab(t)
	l.mustSync()
	l.commit("v2")
	l.write(l.failFlag, "", 0o644)
	if _, err := l.sync(); err == nil {
		t.Fatal("the compiler failure must be reported")
	}
	if err := os.Remove(l.failFlag); err != nil {
		t.Fatal(err)
	}
	l.mustCompileOne("v1")
	if l.commits["a"] != l.marker.commit {
		t.Errorf("commit of the MOF = %s, want the imported one %s", l.commits["a"], l.marker.commit)
	}
	if got, err := os.ReadFile(filepath.Join(l.cfg.Directory, "version")); err != nil || string(got) != "v2" {
		t.Fatalf("local copy = %q (%v), want v2", got, err)
	}
	// An absolute path to the script inside the local copy gives the same result.
	l.cfg.CompilerScript = filepath.Join(l.cfg.Directory, "compile.ps1")
	l.mustCompileOne("v1")
	l.mustSync()
	l.expect("v2", "v2")
}

// TestCompileOne_WithoutTheRepository verifies that the repository is only contacted
// when the local copy does not hold the commit.
func TestCompileOne_WithoutTheRepository(t *testing.T) {
	l := newRepoLab(t)
	l.mustSync()
	l.commit("v2")

	url := l.cfg.URL
	l.cfg.URL = "https://127.0.0.1:1/unreachable.git"
	l.mustCompileOne("v1")

	l.cfg.URL = url
	if err := os.RemoveAll(l.cfg.Directory); err != nil {
		t.Fatal(err)
	}
	l.mustCompileOne("v1") // cloned again, at v2
	l.mustSync()
	l.expect("v2", "v2")
}

// TestCompileOne_Refused verifies that nothing is published when the commit to use is
// not known, or no longer exists.
func TestCompileOne_Refused(t *testing.T) {
	l := newRepoLab(t)
	if err := l.compileOne(); err == nil || !strings.Contains(err.Error(), "no commit was imported yet") {
		t.Errorf("before the first synchronisation: %v", err)
	}
	l.mustSync()
	l.published = map[string]string{}
	l.marker.commit = strings.Repeat("ab", 20)
	if err := l.compileOne(); err == nil || !strings.Contains(err.Error(), "no longer in the repository") {
		t.Errorf("rewritten history: %v", err)
	}
	if len(l.published) != 0 {
		t.Errorf("published: %v", l.published)
	}
	l.mustSync() // imports the current commit
	l.mustCompileOne("v1")
}

// TestExportCommit verifies the directories, the modes and the symbolic links.
func TestExportCommit(t *testing.T) {
	l := newRepoLab(t)
	if err := os.MkdirAll(filepath.Join(l.src, "nodes", "prod"), 0o755); err != nil {
		t.Fatal(err)
	}
	l.write(filepath.Join(l.src, "nodes", "prod", "a.psd1"), "a", 0o644)
	l.write(filepath.Join(l.src, "tool.sh"), "tool", 0o755)
	if err := os.Symlink("nodes", filepath.Join(l.src, "link")); err != nil {
		t.Fatal(err)
	}
	l.commit("v2")
	l.mustSync()
	dir := t.TempDir()
	if err := exportCommit(l.cfg.Directory, l.marker.commit, dir); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"version": "v2", "nodes/prod/a.psd1": "a", "link/prod/a.psd1": "a", "tool.sh": "tool"} {
		if got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))); err != nil || string(got) != want {
			t.Errorf("%s = %q (%v), want %q", name, got, err, want)
		}
	}
	if info, err := os.Stat(filepath.Join(dir, "tool.sh")); err != nil || info.Mode()&0o100 == 0 {
		t.Errorf("tool.sh is not executable (%v)", err)
	}
}

func TestReplaceSourcePath(t *testing.T) {
	const from, to = `C:\Temp\x1`, `D:\dsc\repo`
	text := func(dir string) string {
		return `SourceInfo = "` + strings.ReplaceAll(dir, `\`, `\\`) + `\\a.ps1::5::3::File"; // ` + dir
	}
	if got := string(replaceSourcePath([]byte(text(from)), from, to)); got != text(to) {
		t.Errorf("UTF-8: %s", got)
	}
	bom := []byte{0xFF, 0xFE}
	got := replaceSourcePath(append(bom, encodeUTF16(text(from), binary.LittleEndian)...), from, to)
	if want := append([]byte{0xFF, 0xFE}, encodeUTF16(text(to), binary.LittleEndian)...); !bytes.Equal(got, want) {
		t.Errorf("UTF-16: %q", got)
	}
}
