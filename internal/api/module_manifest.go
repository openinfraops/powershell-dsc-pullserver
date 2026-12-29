package api

import (
	"path/filepath"
	"regexp"
	"strings"
)

var moduleVersionPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)

func extractModuleInfoFromPsd1(filename, content string) (string, string) {
	if filename == "" {
		return "", ""
	}
	name := filepath.Base(filename)
	if ext := filepath.Ext(name); strings.EqualFold(ext, ".psd1") {
		name = strings.TrimSuffix(name, ext)
	}
	return name, manifestVersion(decodeMOFText([]byte(content)))
}

// Read a literal ModuleVersion from the outer hashtable. Never evaluate PowerShell.
// Track nesting so that a RequiredModules entry cannot supply the module version.
func manifestVersion(s string) string {
	depth := 0
	var key, value, version string
	assigned := false
	for len(s) > 0 {
		c := s[0]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			s = s[1:]
			continue
		case c == '#':
			i := strings.IndexByte(s, '\n')
			if i < 0 {
				return ""
			}
			s = s[i:]
			continue
		case strings.HasPrefix(s, "<#"):
			_, rest, ok := strings.Cut(s[2:], "#>")
			if !ok {
				return ""
			}
			s = rest
			continue
		case strings.HasPrefix(s, "@'") || strings.HasPrefix(s, "@\""):
			_, rest, ok := strings.Cut(s[2:], "\n"+s[1:2]+"@")
			if !ok {
				return ""
			}
			s = rest
			if depth == 1 && strings.EqualFold(key, "ModuleVersion") {
				return ""
			}
			continue
		case c == '{' || c == '(':
			if depth == 0 && c != '{' || depth == 1 && strings.EqualFold(key, "ModuleVersion") {
				return ""
			}
			depth++
			s = s[1:]
			continue
		case c == '}' || c == ')' || c == ';' || c == '\n':
			if depth == 1 {
				if c == '\n' && assigned && value == "" && strings.EqualFold(key, "ModuleVersion") {
					s = s[1:]
					continue
				}
				if strings.EqualFold(key, "ModuleVersion") {
					if version != "" || !assigned || !moduleVersionPattern.MatchString(value) {
						return ""
					}
					version = value
				}
				key, value, assigned = "", "", false
			}
			if c == '}' || c == ')' {
				depth--
				if depth == 0 {
					if c != '}' {
						return ""
					}
					return version
				}
			}
			s = s[1:]
			continue
		case c == '=':
			if depth == 1 {
				if assigned && strings.EqualFold(key, "ModuleVersion") {
					return ""
				}
				assigned = true
			}
			s = s[1:]
			continue
		}
		var token string
		if c == '\'' || c == '"' {
			n := quotedEnd(s)
			if n == 0 {
				return ""
			}
			token, s = s[1:n-1], s[n:]
		} else {
			n := 1
			for n < len(s) && !strings.ContainsRune(" \t\r\n#<{}();='\"", rune(s[n])) {
				n++
			}
			token, s = s[:n], s[n:]
		}
		if depth == 0 && token != "@" {
			return ""
		}
		if depth != 1 {
			continue
		}
		if !assigned {
			if key != "" {
				// Ignore continuation lines of unrelated lists, such as FunctionsToExport.
				key = ""
				assigned = true
				continue
			}
			key = token
		} else if strings.EqualFold(key, "ModuleVersion") {
			if value != "" || token == "" {
				return ""
			}
			value = token
		}
	}
	return ""
}

// quotedEnd skips doubled quotes and PowerShell backtick escapes.
func quotedEnd(s string) int {
	for i := 1; i < len(s); i++ {
		if s[0] == '"' && s[i] == 0x60 {
			i++
			continue
		}
		if s[i] != s[0] {
			continue
		}
		if i+1 < len(s) && s[i+1] == s[0] {
			i++
			continue
		}
		return i + 1
	}
	return 0
}
