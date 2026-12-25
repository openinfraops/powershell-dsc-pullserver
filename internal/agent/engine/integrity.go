package engine

import (
	"context"
)

// reDownloadMof fetches the current MOF for configName from the server, whose
// checksum is authoritative (brief §7.4), verifies it (fail closed in the
// adapter) and writes it to the layout — overwriting a tampered stored copy and
// refreshing its meta.json. It returns the verified checksum. When the server is
// unreachable it errors, so the caller never trusts a tampered local copy (R6).
func (e *Engine) reDownloadMof(ctx context.Context, configName string) (string, error) {
	mof, checksum, err := e.Pull.ConfigurationContent(ctx, e.AgentID, configName)
	if err != nil {
		return "", err
	}
	if err := e.store().Save(configName, checksum, mof); err != nil {
		return "", err
	}
	return checksum, nil
}
