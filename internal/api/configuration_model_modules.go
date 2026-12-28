package api

import (
	"encoding/binary"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// mofModule is the module named by one instance of a MOF. The version is empty when
// the instance gives none.
type mofModule struct {
	name    string
	version string
	deps    []string
}

// scanMOFModules returns the module of each instance of a MOF, in the order of the
// file. The same module comes back once per instance that names it.
func scanMOFModules(mofBytes []byte) []mofModule {
	var found []mofModule
	// An instance is read into pending and only committed when the next one starts:
	// ModuleName and ModuleVersion may come in either order, which PowerShell 7 can
	// produce. A line "}" is not the end of an instance: a list ends with it too.
	var pending mofModule
	commit := func() {
		if pending.name != "" {
			found = append(found, pending)
		}
		pending = mofModule{}
	}

	for _, line := range strings.Split(decodeMOFText(mofBytes), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		line = strings.ReplaceAll(line, ";", "")

		switch {
		case strings.HasPrefix(line, "instance of "):
			commit()

		case strings.HasPrefix(line, "ModuleName = "):
			pending.name = strings.Trim(line[len("ModuleName = "):], " \"'{}[];")

		case strings.HasPrefix(line, "ModuleVersion = "):
			pending.version = strings.Trim(line[len("ModuleVersion = "):], " \"'{}[];")

		case strings.HasPrefix(line, "RequiredModules = "):
			for _, dep := range strings.Split(line[len("RequiredModules = "):], ",") {
				dep = strings.Trim(dep, " \"'{}[];")
				if dep != "" {
					pending.deps = append(pending.deps, dep)
				}
			}
		}
	}
	commit()
	return found
}

// mofNeedsModule reports whether a MOF needs this version of a module. The name is
// compared without the case. An instance that names the module without a version can
// use any version, so it counts too.
func mofNeedsModule(mofBytes []byte, name, version string) bool {
	for _, m := range scanMOFModules(mofBytes) {
		if strings.EqualFold(m.name, name) && (m.version == "" || m.version == version) {
			return true
		}
	}
	return false
}

// parseModulesFromMOFBytes lists the modules of a MOF for the page of a configuration:
// one entry per name, with the last version found. Use mofNeedsModule to know whether
// a version is in use.
func parseModulesFromMOFBytes(mofBytes []byte) []map[string]interface{} {
	modMap := map[string]map[string]interface{}{}
	for _, m := range scanMOFModules(mofBytes) {
		entry, ok := modMap[m.name]
		if !ok {
			entry = map[string]interface{}{"name": m.name}
			modMap[m.name] = entry
		}
		if m.version != "" {
			entry["version"] = m.version
		}
		if len(m.deps) > 0 {
			entry["dependencies"] = m.deps
		}
	}

	names := make([]string, 0, len(modMap))
	for name := range modMap {
		names = append(names, name)
	}
	sort.Strings(names)

	modules := make([]map[string]interface{}, 0, len(names))
	for _, name := range names {
		modules = append(modules, modMap[name])
	}
	return modules
}

func decodeMOFText(content []byte) string {
	if len(content) == 0 {
		return ""
	}

	if len(content) >= 3 {
		if content[0] == 0xEF && content[1] == 0xBB && content[2] == 0xBF {
			return string(content[3:])
		}
	}

	if len(content) >= 2 {
		if content[0] == 0xFF && content[1] == 0xFE {
			return decodeUTF16(content[2:], true)
		}
		if content[0] == 0xFE && content[1] == 0xFF {
			return decodeUTF16(content[2:], false)
		}
	}

	if looksLikeUTF16LE(content) {
		return decodeUTF16(content, true)
	}
	if looksLikeUTF16BE(content) {
		return decodeUTF16(content, false)
	}

	if utf8.Valid(content) {
		return string(content)
	}

	return string(content)
}

func decodeUTF16(content []byte, littleEndian bool) string {
	if len(content) < 2 {
		return ""
	}
	if len(content)%2 != 0 {
		content = content[:len(content)-1]
	}

	u16 := make([]uint16, 0, len(content)/2)
	for i := 0; i+1 < len(content); i += 2 {
		if littleEndian {
			u16 = append(u16, binary.LittleEndian.Uint16(content[i:i+2]))
		} else {
			u16 = append(u16, binary.BigEndian.Uint16(content[i:i+2]))
		}
	}

	return string(utf16.Decode(u16))
}

func looksLikeUTF16LE(content []byte) bool {
	evenZeroRatio, oddZeroRatio, ok := zeroRatios(content)
	if !ok {
		return false
	}

	return oddZeroRatio > 0.30 && evenZeroRatio < 0.20
}

func looksLikeUTF16BE(content []byte) bool {
	evenZeroRatio, oddZeroRatio, ok := zeroRatios(content)
	if !ok {
		return false
	}

	return evenZeroRatio > 0.30 && oddZeroRatio < 0.20
}

func zeroRatios(content []byte) (float64, float64, bool) {
	sample := content
	if len(sample) > 256 {
		sample = sample[:256]
	}

	oddCount := 0
	oddZero := 0
	evenCount := 0
	evenZero := 0

	for i, b := range sample {
		if i%2 == 0 {
			evenCount++
			if b == 0 {
				evenZero++
			}
		} else {
			oddCount++
			if b == 0 {
				oddZero++
			}
		}
	}

	if oddCount == 0 || evenCount == 0 {
		return 0, 0, false
	}

	oddZeroRatio := float64(oddZero) / float64(oddCount)
	evenZeroRatio := float64(evenZero) / float64(evenCount)

	return evenZeroRatio, oddZeroRatio, true
}
