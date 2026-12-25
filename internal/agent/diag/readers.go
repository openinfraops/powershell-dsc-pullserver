package diag

import "context"

// ProxyFacts is the three proxy sources the D2 check compares: the machine
// WinHTTP proxy, the SYSTEM per-user proxy, and the proxy configured for the
// agent. Both registry reads are Windows-only; off Windows they are empty.
type ProxyFacts struct {
	WinHTTP string `json:"winhttp,omitempty"`
	PerUser string `json:"per_user,omitempty"`
	Agent   string `json:"agent,omitempty"`
}

// ProxyReader reads the proxy configuration sources (D2). The real
// implementation reads the WinHTTP and SYSTEM per-user registry; tests inject a
// fake.
type ProxyReader interface {
	Read(ctx context.Context) (ProxyFacts, error)
}

// EventLogReader reads the most recent errors from the DSC operational log (D6).
// The real implementation reads Microsoft-Windows-DSC/Operational; tests inject
// a fake.
type EventLogReader interface {
	Read(ctx context.Context, max int) ([]string, error)
}

// DiskReader reports free bytes on a volume (D7).
type DiskReader interface {
	FreeBytes(path string) (uint64, error)
}

// ReaderSet bundles the platform readers the D-checks need. It is built for the
// running platform; tests build their own with fakes.
type ReaderSet struct {
	Proxy    ProxyReader
	EventLog EventLogReader
	Disk     DiskReader
}

// NewReaderSet returns the platform readers for the D1-D7 checks.
func NewReaderSet() ReaderSet {
	return ReaderSet{
		Proxy:    newProxyReader(),
		EventLog: newEventLogReader(),
		Disk:     newDiskReader(),
	}
}
