package service

import (
	"os"
	"path/filepath"
	"testing"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func TestSyncGitRepositoryClonesAndFastForwards(t *testing.T) {
	root := t.TempDir()
	remotePath := filepath.Join(root, "remote")
	remote, err := git.PlainInit(remotePath, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remotePath, "config.psd1"), []byte("version one"), 0600); err != nil {
		t.Fatal(err)
	}
	remoteWorktree, err := remote.Worktree()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remoteWorktree.Add("config.psd1"); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteWorktree.Commit("initial", &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.invalid"}}); err != nil {
		t.Fatal(err)
	}

	checkoutPath := filepath.Join(root, "checkout")
	if changed, err := SyncGitRepository(checkoutPath, remotePath, "master"); err != nil {
		t.Fatalf("initial clone: %v", err)
	} else if !changed {
		t.Fatal("initial clone should report a change")
	}
	checkout, err := git.PlainOpen(checkoutPath)
	if err != nil {
		t.Fatal(err)
	}
	before, err := checkout.Head()
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(remotePath, "config.psd1"), []byte("version two"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteWorktree.Add("config.psd1"); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteWorktree.Commit("update", &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.invalid"}}); err != nil {
		t.Fatal(err)
	}

	if changed, err := SyncGitRepository(checkoutPath, remotePath, "master"); err != nil {
		t.Fatalf("fast-forward: %v", err)
	} else if !changed {
		t.Fatal("fast-forward to a new commit should report a change")
	}
	after, err := checkout.Head()
	if err != nil {
		t.Fatal(err)
	}
	if after.Hash() == before.Hash() {
		t.Fatal("checkout did not advance to the updated remote commit")
	}
	content, err := os.ReadFile(filepath.Join(checkoutPath, "config.psd1"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "version two" {
		t.Fatalf("checkout content = %q, want %q", content, "version two")
	}
}

func TestSyncGitRepositoryRejectsNonEmptyDirectory(t *testing.T) {
	root := t.TempDir()
	checkoutPath := filepath.Join(root, "not-a-repository")
	if err := os.MkdirAll(checkoutPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkoutPath, "keep.txt"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncGitRepository(checkoutPath, filepath.Join(root, "missing.git"), "main"); err == nil {
		t.Fatal("expected non-empty directory to be rejected")
	}
	if _, err := os.Stat(filepath.Join(checkoutPath, "keep.txt")); err != nil {
		t.Fatalf("existing directory content was changed: %v", err)
	}
}

func TestSyncGitRepositoryReportsChange(t *testing.T) {
	root := t.TempDir()
	remotePath := filepath.Join(root, "remote")
	remote, err := git.PlainInit(remotePath, false)
	if err != nil {
		t.Fatal(err)
	}
	remoteWorktree, err := remote.Worktree()
	if err != nil {
		t.Fatal(err)
	}
	commit := func(message string, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(remotePath, "config.psd1"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := remoteWorktree.Add("config.psd1"); err != nil {
			t.Fatal(err)
		}
		if _, err := remoteWorktree.Commit(message, &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.invalid"}}); err != nil {
			t.Fatal(err)
		}
	}
	commit("initial", "version one")

	checkoutPath := filepath.Join(root, "checkout")
	if changed, err := SyncGitRepository(checkoutPath, remotePath, "master"); err != nil {
		t.Fatalf("initial clone: %v", err)
	} else if !changed {
		t.Fatal("initial clone should report a change")
	}

	if changed, err := SyncGitRepository(checkoutPath, remotePath, "master"); err != nil {
		t.Fatalf("idempotent sync: %v", err)
	} else if changed {
		t.Fatal("sync with no remote change should report no change")
	}

	commit("update", "version two")
	if changed, err := SyncGitRepository(checkoutPath, remotePath, "master"); err != nil {
		t.Fatalf("sync after remote commit: %v", err)
	} else if !changed {
		t.Fatal("sync after a new remote commit should report a change")
	}
}

func TestValidateConfigurationRepoURL(t *testing.T) {
	valid := []string{
		"https://github.com/openinfraops/configurations.git",
		"https://git.example.com/org/repo",
		"https://github.com/org/repo.git",
	}
	for _, u := range valid {
		if err := ValidateConfigurationRepoURL(u); err != nil {
			t.Errorf("expected %q to be accepted, got error: %v", u, err)
		}
	}

	// An HTTP repository would send BasicAuth credentials in cleartext and let an
	// on-path attacker substitute the fetched content (compiler). It must be
	// rejected, as must every other non-HTTPS scheme.
	invalid := []string{
		"",
		"http://github.com/openinfraops/configurations.git",
		"http://git.example.com/org/repo",
		"ssh://git@github.com/openinfraops/configurations.git",
		"git@github.com:openinfraops/configurations.git",
		"git://github.com/openinfraops/configurations.git",
		"file:///srv/configurations",
		"https://",
		"https:///path",
		"not a url",
	}
	for _, u := range invalid {
		if err := ValidateConfigurationRepoURL(u); err == nil {
			t.Errorf("expected %q to be rejected, but it was accepted", u)
		}
	}
}
