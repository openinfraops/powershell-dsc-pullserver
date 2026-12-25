package engine

import (
	"slices"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/moflib"
)

// ModuleRef is a module that a configuration needs.
type ModuleRef struct {
	Name    string
	Version string
}

// builtinModule is part of Windows: it is never on the pull server.
const builtinModule = "PSDesiredStateConfiguration"

// requiredModules lists the modules to have on the node before the apply, each version
// once. RequiredModules is not followed: it gives no version to ask the server for.
func requiredModules(mof []byte) []ModuleRef {
	var out []ModuleRef
	for _, r := range moflib.ModuleRefs(mof) {
		ref := ModuleRef{Name: r.Name, Version: r.Version}
		if !strings.EqualFold(r.Name, builtinModule) && !slices.Contains(out, ref) {
			out = append(out, ref)
		}
	}
	return out
}
