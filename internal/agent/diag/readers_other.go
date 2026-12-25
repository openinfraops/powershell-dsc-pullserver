//go:build !windows

package diag

import (
	"context"
	"errors"
)

// Off Windows the reader implementations are stubs: there is no WinHTTP/per-user
// registry proxy, no DSC operational event log and no per-volume disk reporting
// that matters (there is no Linux agent). The checks report "unknown" for these
// sources, which is honest, and unit tests inject fakes.

type stubProxyReader struct{}

func (stubProxyReader) Read(ctx context.Context) (ProxyFacts, error) {
	return ProxyFacts{}, errors.New("diag: proxy readers are not supported on this platform")
}

func newProxyReader() ProxyReader { return stubProxyReader{} }

type stubEventLogReader struct{}

func (stubEventLogReader) Read(ctx context.Context, max int) ([]string, error) {
	return nil, errors.New("diag: DSC event log is not supported on this platform")
}

func newEventLogReader() EventLogReader { return stubEventLogReader{} }

type stubDiskReader struct{}

func (stubDiskReader) FreeBytes(path string) (uint64, error) {
	return 0, errors.New("diag: disk space is not reported on this platform")
}

func newDiskReader() DiskReader { return stubDiskReader{} }
