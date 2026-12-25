// Package moflib reads the text of a compiled configuration (MOF). The server and
// dsc-agent both use it, so that they agree on what a configuration needs. It imports
// only the standard library: the agent must not depend on a server package.
package moflib

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ModuleRef is the module named by one resource of a MOF.
type ModuleRef struct {
	Name         string
	Version      string   // empty when the resource gives none
	Dependencies []string // RequiredModules, rarely present
}

// ModuleRefs returns the module of each resource, in the order of the document and with
// its repetitions. The compiler writes the properties of a resource in any order, and an
// array property ends with "};" like the resource itself: a resource is what lies
// between two "instance of" lines.
func ModuleRefs(mof []byte) []ModuleRef {
	var refs []ModuleRef
	var cur ModuleRef
	flush := func() {
		if cur.Name != "" {
			refs = append(refs, cur)
		}
		cur = ModuleRef{}
	}
	for _, line := range strings.Split(DecodeText(mof), "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, ";", ""))
		if strings.HasPrefix(line, "instance of ") {
			flush()
			continue
		}
		key, value, ok := strings.Cut(line, " = ")
		if !ok {
			continue
		}
		value = strings.Trim(value, " \"'{}[]")
		switch key {
		case "ModuleName":
			if cur.Name != "" {
				flush()
			}
			cur.Name = value
		case "ModuleVersion":
			if value != "" {
				cur.Version = value
			}
		case "RequiredModules":
			for _, dep := range strings.Split(value, ",") {
				if dep = strings.Trim(dep, " \"'{}[]"); dep != "" {
					cur.Dependencies = append(cur.Dependencies, dep)
				}
			}
		}
	}
	flush()
	return refs
}

// DecodeText returns the text of a MOF: UTF-8 or UTF-16, with or without a byte order
// mark. Windows PowerShell writes UTF-16.
func DecodeText(content []byte) string {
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
