package auth

import (
	"os"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/config"
)

// ResolveJWTSecret returns the effective JWT signing/verification secret used by
// web authentication. It is the single source of truth for every signing and
// verification path, so a weak key cannot be used inconsistently:
//
//  1. the JWT_SECRET environment variable, when set (a deliberately strong
//     operator override), then
//  2. web_ui.shared_secret, then
//  3. dsc_pullserver.shared_secret (backward compatibility).
//
// The same value is validated at startup (see FatalSecurityErrors): a weak or
// placeholder key that would let an attacker forge an administrator session
// causes the server to refuse to start.
func ResolveJWTSecret(appCfg *config.AppConfig) string {
	if override := strings.TrimSpace(os.Getenv("JWT_SECRET")); override != "" {
		return override
	}
	if appCfg == nil {
		return ""
	}
	if appCfg.WebUI.SharedAccessSecret != "" {
		return appCfg.WebUI.SharedAccessSecret
	}
	return appCfg.DSCPullServer.SharedAccessSecret
}
