package api

import (
	"sort"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/moflib"
)

// parseModulesFromMOFBytes lists the modules of a MOF for the web console: one entry per
// name, with the last version and dependencies found.
func parseModulesFromMOFBytes(mofBytes []byte) []map[string]interface{} {
	modules := []map[string]interface{}{}
	byName := map[string]map[string]interface{}{}
	for _, ref := range moflib.ModuleRefs(mofBytes) {
		m, ok := byName[ref.Name]
		if !ok {
			m = map[string]interface{}{"name": ref.Name}
			byName[ref.Name] = m
			modules = append(modules, m)
		}
		if ref.Version != "" {
			m["version"] = ref.Version
		}
		if len(ref.Dependencies) > 0 {
			m["dependencies"] = ref.Dependencies
		}
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i]["name"].(string) < modules[j]["name"].(string) })
	return modules
}
