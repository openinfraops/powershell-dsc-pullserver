package modules

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// locations are the facts of the machine that give the module path.
type locations struct {
	allUsers string // <Program Files>\WindowsPowerShell\Modules
	psHome   string // <System32>\WindowsPowerShell\v1.0\Modules
	machine  string // PSModulePath of the machine, expanded; empty when it does not exist
}

// modulePath returns the directories where Windows PowerShell, started by SYSTEM, looks
// for modules. These are the documented rules (about_PSModulePath, 5.1):
//   - no PSModulePath: the default directories;
//   - it has the directory of Windows: the "all users" directory is always added;
//   - it does not: an administrator chose the list, which is used as it is.
//
// The directory of the current user is left out: nothing is installed for SYSTEM alone.
func (l locations) modulePath() []string {
	var dirs []string
	for _, d := range strings.Split(l.machine, ";") {
		if d = strings.Trim(d, ` "`); d != "" {
			dirs = append(dirs, d)
		}
	}
	if len(dirs) == 0 {
		return []string{l.allUsers, l.psHome}
	}
	if containsDir(dirs, l.psHome) && !containsDir(dirs, l.allUsers) {
		dirs = append([]string{l.allUsers}, dirs...)
	}
	return dirs
}

// containsDir compares like Windows: no case, either slash, a final one or not.
func containsDir(dirs []string, dir string) bool {
	norm := func(d string) string {
		return strings.TrimRight(strings.ReplaceAll(d, "/", `\`), `\`)
	}
	return slices.ContainsFunc(dirs, func(d string) bool { return strings.EqualFold(norm(d), norm(dir)) })
}

// NewSystemInstaller installs for all the users of this machine, where Windows PowerShell
// looks for modules. The module path is read again at each use: an administrator can
// change it while the service runs.
func NewSystemInstaller(allowOverwrite bool) *Installer {
	in := NewInstaller(defaultAllUsers, allowOverwrite)
	if l, err := readLocations(); err == nil {
		in.Root = l.allUsers
	}
	in.ModulePath = func() ([]string, error) {
		l, err := readLocations()
		if err != nil {
			return nil, err
		}
		return l.modulePath(), nil
	}
	return in
}

// defaultAllUsers is only used when Windows does not say where Program Files is; Ready
// then fails with the reason.
const defaultAllUsers = `C:\Program Files\WindowsPowerShell\Modules`

// Ready refuses to install where Windows PowerShell would not find the module: the apply
// would fail later, without saying why.
func (in *Installer) Ready() error {
	if in.ModulePath == nil {
		return nil
	}
	dirs, err := in.ModulePath()
	if err != nil {
		return fmt.Errorf("modules: cannot read the PSModulePath of the machine: %w", err)
	}
	if !containsDir(dirs, in.Root) {
		return fmt.Errorf("modules: %s is not in the PSModulePath of the machine, add it", in.Root)
	}
	return nil
}

// searchDirs returns the directories where a module counts as present: only those that
// Windows PowerShell reads.
func (in *Installer) searchDirs() []string {
	if in.ModulePath == nil {
		return []string{in.Root}
	}
	dirs, err := in.ModulePath()
	if err != nil {
		return nil
	}
	return dirs
}

// errNotWindows is the answer of readLocations elsewhere.
var errNotWindows = errors.New("only on Windows")
