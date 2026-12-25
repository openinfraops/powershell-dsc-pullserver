package engine

import (
	"errors"
	"fmt"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/dscpm"
)

// preApplyError is a failure before Start-DscConfiguration was reached. No DSC run
// explains it, so its text goes to the Errors of the report: a short fixed cause, then
// the escaped error. It never holds MOF content or an HTTP body.
type preApplyError struct {
	cause  string
	module bool
	err    error
}

func (e *preApplyError) Error() string { return e.cause + ": " + e.err.Error() }
func (e *preApplyError) Unwrap() error { return e.err }

// downloadError explains why the MOF of a configuration is not available.
func downloadError(configName string, err error) error {
	cause := "download failed"
	var sum *dscpm.ErrChecksum
	var space *diskSpaceError
	switch {
	case errors.As(err, &sum):
		cause = "checksum mismatch"
	case errors.As(err, &space):
		cause = "not enough disk space"
	}
	return &preApplyError{cause: "configuration " + configName + ": " + cause, err: err}
}

// moduleError explains that a required module is missing.
func moduleError(m ModuleRef, err error) error {
	return &preApplyError{cause: fmt.Sprintf("module %s %s could not be installed", m.Name, m.Version), module: true, err: err}
}

// downloadRefused reports whether the server refused the MOF to this node (a 4xx:
// quarantine, gate, pending registration). The route of the modules knows no node: a
// 4xx there means that the module is not on the server, which is a failure.
func downloadRefused(err error) bool {
	var p *preApplyError
	if errors.As(err, &p) && p.module {
		return false
	}
	return serverRefused(err)
}

// DiskReader reads the free space of the volume that holds path. It is satisfied by
// the reader of the diag package.
type DiskReader interface {
	FreeBytes(path string) (uint64, error)
}

// unknownDownloadSize is the size assumed for a download that announces none.
const unknownDownloadSize = 50 << 20

// diskSpaceError: the volume cannot hold a download.
type diskSpaceError struct{ need, free uint64 }

func (e *diskSpaceError) Error() string {
	return fmt.Sprintf("%d MB needed, %d MB free", (e.need+1<<20-1)>>20, e.free>>20)
}

// CheckSpace is called before the body of a MOF or of a module is read. It asks for
// twice the announced size (the download and its installed copy), 100 MB when there is
// none. When the free space cannot be read the download goes on.
func (e *Engine) CheckSpace(contentLength int64) error {
	if e.Disk == nil {
		return nil
	}
	if contentLength < 0 {
		contentLength = unknownDownloadSize
	}
	need := 2 * uint64(contentLength)
	root := e.Work.Root()
	if err := e.Guard.Ensure(root); err != nil {
		return err
	}
	free, err := e.Disk.FreeBytes(root)
	if err != nil {
		e.warn("disk", "cannot read the free disk space, the download goes on", map[string]any{"error": err.Error()})
		return nil
	}
	if free < need {
		return &diskSpaceError{need: need, free: free}
	}
	return nil
}
