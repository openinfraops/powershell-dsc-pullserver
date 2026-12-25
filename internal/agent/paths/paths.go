// Package paths is the single source of the agent's on-disk layout (brief §7.4).
// It resolves every path under the work directory (tmp staging, per-configuration
// version directories, per-run apply directories and the module cache) so no
// package interpolates its own path, and it validates the names that become path
// components (review S3, task T1/T5). Creation with a restrictive ACL is behind a
// Guard interface so the Windows behaviour can be unit-tested with a no-op.
package paths

import (
	"fmt"
	"path/filepath"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/names"
)

// TargetHostLocal is the MOF target name that makes an apply directory use
// localhost.mof. The alternative is the machine host name. VERIFY(T9): which the
// server's MOFs require for Start-DscConfiguration -Path.
const TargetHostLocal = "localhost"

// Layout resolves the agent's on-disk layout rooted at a work directory.
type Layout struct {
	root   string // work dir (brief §7.4), e.g. C:\ProgramData\DscAgent\work
	target string // MOF target node name used for the apply file, e.g. "localhost"
}

// New returns a Layout rooted at root with the given MOF target node name. The
// target is the file name handed to Start-DscConfiguration (<target>.mof); it is
// either TargetHostLocal or a machine host name.
func New(root, target string) (*Layout, error) {
	if root == "" {
		return nil, fmt.Errorf("paths: empty root")
	}
	if target == "" {
		return nil, fmt.Errorf("paths: empty target")
	}
	return &Layout{root: filepath.Clean(root), target: target}, nil
}

// Root returns the work directory.
func (l *Layout) Root() string { return l.root }

// TmpDir is where downloads are staged before verification (brief §7.4).
func (l *Layout) TmpDir() string {
	return filepath.Join(l.root, "tmp")
}

// ConfigDir is the per-configuration directory.
//   - configs\<name>
func (l *Layout) ConfigDir(name string) (string, error) {
	if err := names.ConfigName(name); err != nil {
		return "", err
	}
	return filepath.Join(l.root, "configs", name), nil
}

// VersionDir is one downloaded version of a configuration:
//
//	configs\<name>\<checksum>
func (l *Layout) VersionDir(name, checksum string) (string, error) {
	if err := names.ConfigName(name); err != nil {
		return "", err
	}
	if err := names.Checksum(checksum); err != nil {
		return "", err
	}
	return filepath.Join(l.root, "configs", name, checksum), nil
}

// MOFPath is the verified MOF as stored on the node:
//
//	configs\<name>\<checksum>\<target>.mof
func (l *Layout) MOFPath(name, checksum string) (string, error) {
	dir, err := l.VersionDir(name, checksum)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, l.TargetMOFName()), nil
}

// MetaPath is the per-version audit record stored next to the MOF (brief §7.4):
//
//	configs\<name>\<checksum>\meta.json
func (l *Layout) MetaPath(name, checksum string) (string, error) {
	dir, err := l.VersionDir(name, checksum)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "meta.json"), nil
}

// RunDir is the per-run apply directory handed to Start-DscConfiguration:
//
//	run\<jobId>
func (l *Layout) RunDir(jobID string) (string, error) {
	if err := names.JobID(jobID); err != nil {
		return "", err
	}
	return filepath.Join(l.root, "run", jobID), nil
}

// RunMOF is the copy of the MOF handed to Start-DscConfiguration for one run:
//
//	run\<jobId>\<target>.mof
func (l *Layout) RunMOF(jobID string) (string, error) {
	dir, err := l.RunDir(jobID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, l.TargetMOFName()), nil
}

// RunMOFWithinDir is the target MOF file path inside an already-resolved per-run
// directory. It lets the engine hand an absolute run directory to the apply
// script while keeping the file name (and thus the path) owned by the layout.
func (l *Layout) RunMOFWithinDir(runDir string) (string, error) {
	if runDir == "" {
		return "", fmt.Errorf("paths: empty run dir")
	}
	return filepath.Join(filepath.Clean(runDir), l.TargetMOFName()), nil
}

// ModuleCacheDir is where module zips are staged during install:
//
//	modules\cache
func (l *Layout) ModuleCacheDir() string {
	return filepath.Join(l.root, "modules", "cache")
}

// TargetMOFName returns the MOF file name the LCM is given, e.g. "localhost.mof"
// or "<computername>.mof".
func (l *Layout) TargetMOFName() string {
	return l.target + ".mof"
}

// Target returns the configured MOF target node name.
func (l *Layout) Target() string { return l.target }
