package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/logs"
)

// compileImportedCommit compiles one node from the last commit whose configurations
// were all imported (#53). A newer commit, pushed or already fetched, waits for the
// synchronisation, which publishes it for every ring at once.
//
// The repository is not contacted when the commit is in the local copy: a node can be
// compiled while the synchronisation is in error.
func compileImportedCommit(config ConfigurationRepoConfig, names []string, nodeName string, tags map[string][]string, certDER, repoDir string) ([]CompiledConfiguration, error) {
	if config.ImportedCommit == nil {
		return nil, fmt.Errorf("the imported commit is not recorded")
	}
	commit, _, err := config.ImportedCommit.Get()
	if err != nil {
		return nil, fmt.Errorf("read the imported commit: %w", err)
	}
	if commit == "" {
		return nil, fmt.Errorf("no commit was imported yet: run the synchronisation of the configuration repository first")
	}
	if err := ensureLocalCommit(config, repoDir, commit); err != nil {
		return nil, err
	}
	head, err := checkoutCommit(repoDir)
	if err != nil {
		return nil, err
	}
	logs.Infof("[CONFIGURATION REPO] Compiling %s from the imported commit %s", nodeName, commit)
	if head == commit {
		return wrapImported(commit)(compileNodeContext(config, names, nodeName, tags, certDER, repoDir))
	}

	// The local copy is ahead, after an import that failed. It is left as it is, and
	// the commit is written elsewhere.
	exportDir, err := os.MkdirTemp("", "dsc-imported-commit-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(exportDir)
	if err := exportCommit(repoDir, commit, exportDir); err != nil {
		return nil, fmt.Errorf("export the imported commit %s: %w", commit, err)
	}
	config.CompilerScript = scriptInExport(config.CompilerScript, repoDir, exportDir)
	compiled, err := wrapImported(commit)(compileNodeContext(config, names, nodeName, tags, certDER, exportDir))
	for i := range compiled {
		// PowerShell writes the path of the source in the MOF (SourceInfo). With the
		// temporary path, each compilation would look like a new version.
		compiled[i].Data = replaceSourcePath(compiled[i].Data, exportDir, repoDir)
	}
	return compiled, err
}

// wrapImported records the commit of the MOFs. It also names it in a compilation
// error: the configuration of the node may only exist in a newer one.
func wrapImported(commit string) func([]CompiledConfiguration, error) ([]CompiledConfiguration, error) {
	return func(compiled []CompiledConfiguration, err error) ([]CompiledConfiguration, error) {
		if err != nil {
			return nil, fmt.Errorf("compile from the imported commit %s: %w", commit, err)
		}
		return fromCommit(compiled, commit), nil
	}
}

// ensureLocalCommit makes sure that the local copy holds the commit. It only contacts
// the repository when it does not, for example when the copy was deleted.
func ensureLocalCommit(config ConfigurationRepoConfig, repoDir, commit string) error {
	found, err := hasCommit(repoDir, commit)
	if err != nil || found {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), configurationGitSyncTimeout)
	defer cancel()
	if _, err := syncGitRepositoryContext(ctx, repoDir, config.URL, config.Branch, config.RepositoryUsername, config.RepositoryPassword); err != nil {
		return err
	}
	if found, err = hasCommit(repoDir, commit); err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("the imported commit %s is no longer in the repository (rewritten history?): run the synchronisation to import the current one", commit)
	}
	return nil
}

func hasCommit(repoDir, commit string) (bool, error) {
	repository, err := git.PlainOpen(repoDir)
	if errors.Is(err, git.ErrRepositoryNotExists) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open git checkout: %w", err)
	}
	_, err = repository.CommitObject(plumbing.NewHash(commit))
	if errors.Is(err, plumbing.ErrObjectNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the commit %s: %w", commit, err)
	}
	return true, nil
}

// exportCommit writes the files of a commit to dir. It changes neither the files nor
// the branch of the local copy.
func exportCommit(repoDir, commit, dir string) error {
	repository, err := git.PlainOpen(repoDir)
	if err != nil {
		return err
	}
	commitObject, err := repository.CommitObject(plumbing.NewHash(commit))
	if err != nil {
		return err
	}
	files, err := commitObject.Files()
	if err != nil {
		return err
	}
	defer files.Close()
	// The symbolic links come last, so that no file is written through one.
	var links []*object.File
	err = files.ForEach(func(f *object.File) error {
		if !filepath.IsLocal(filepath.FromSlash(f.Name)) {
			return fmt.Errorf("unsafe path %q", f.Name)
		}
		if f.Mode == filemode.Symlink {
			links = append(links, f)
			return nil
		}
		return exportFile(f, filepath.Join(dir, filepath.FromSlash(f.Name)))
	})
	if err != nil {
		return err
	}
	for _, f := range links {
		if err := exportLink(f, filepath.Join(dir, filepath.FromSlash(f.Name))); err != nil {
			return err
		}
	}
	return nil
}

func exportFile(f *object.File, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	mode, err := f.Mode.ToOSFileMode()
	if err != nil {
		return err
	}
	reader, err := f.Reader()
	if err != nil {
		return err
	}
	defer reader.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode.Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, reader); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func exportLink(f *object.File, path string) error {
	target, err := f.Contents()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	err = os.Symlink(filepath.FromSlash(target), path)
	if err != nil && runtime.GOOS == "windows" {
		// Links need a privilege on Windows: git writes a file with the target instead.
		return os.WriteFile(path, []byte(target), 0600)
	}
	return err
}

// scriptInExport returns the compiler script to use with an export. A script given by
// an absolute path inside the local copy is taken from the export too.
func scriptInExport(script, repoDir, exportDir string) string {
	if !filepath.IsAbs(script) {
		return script
	}
	if rel, err := filepath.Rel(repoDir, script); err == nil && filepath.IsLocal(rel) {
		return filepath.Join(exportDir, rel)
	}
	return script
}

// replaceSourcePath replaces a directory in the text of a MOF, in UTF-8 and in UTF-16.
// A string of a MOF doubles the backslashes.
func replaceSourcePath(mof []byte, from, to string) []byte {
	escape := func(s string) string { return strings.ReplaceAll(s, `\`, `\\`) }
	for _, pair := range [][2]string{{escape(from), escape(to)}, {from, to}} {
		mof = bytes.ReplaceAll(mof, []byte(pair[0]), []byte(pair[1]))
		for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
			mof = bytes.ReplaceAll(mof, encodeUTF16(pair[0], order), encodeUTF16(pair[1], order))
		}
	}
	return mof
}

func encodeUTF16(s string, order binary.AppendByteOrder) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(s)) {
		out = order.AppendUint16(out, unit)
	}
	return out
}
