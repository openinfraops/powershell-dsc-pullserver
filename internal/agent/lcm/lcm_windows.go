//go:build windows

package lcm

import (
	"os"
	"path/filepath"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/agent/psrun"
)

// lcmScriptTimeout bounds one LCM script. Compiling and applying a
// meta-configuration can be slow, so it is generous.
const lcmScriptTimeout = 5 * time.Minute

func newPlatformManager(protectedDir string) Manager {
	r := psrun.New(lcmScriptTimeout)
	r.SetScriptDir(protectedDir)
	return &scriptManager{run: r, workDir: protectedDir,
		confDir: filepath.Join(os.Getenv("SystemRoot"), "System32", "Configuration")}
}
