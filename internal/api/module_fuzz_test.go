package api

import (
	"path/filepath"
	"strings"
	"testing"
)

// FuzzExtractModuleInfoFromPsd1 fuzzes the name/version extraction that takes
// the root .psd1 file name. Property: when a name is supplied, the extracted
// module name equals the .psd1 basename with the suffix removed.
func FuzzExtractModuleInfoFromPsd1(f *testing.F) {
	for _, s := range []string{
		"MyModule", "MyModule.psd1", "a/b/MyModule.psd1", "", "x.PSD1",
	} {
		f.Add(s, "@{\nModuleVersion='1.0'\n}")
	}
	f.Add("Nested.psd1", "@{ RequiredModules=@(@{ModuleVersion='2.0'}); ModuleVersion='1.0' }")
	f.Fuzz(func(t *testing.T, psd1Name, psd1Content string) {
		name, version := extractModuleInfoFromPsd1(psd1Name, psd1Content)
		if version != "" && !moduleVersionPattern.MatchString(version) {
			t.Fatalf("invalid version %q", version)
		}
		if psd1Name != "" {
			want := filepath.Base(psd1Name)
			if strings.EqualFold(filepath.Ext(want), ".psd1") {
				want = strings.TrimSuffix(want, filepath.Ext(want))
			}
			if name != want {
				t.Fatalf("extractModuleInfoFromPsd1(%q,%q) name=%q, want %q", psd1Name, psd1Content, name, want)
			}
		}
	})
}

// FuzzUnsafeZipEntryName fuzzes the zip-slip guard used when re-packing an
// uploaded module archive. Property: a name the guard deems SAFE must not
// contain `..`, a backslash, nor an absolute/relative traversal prefix.
func FuzzUnsafeZipEntryName(f *testing.F) {
	for _, s := range []string{
		"module.psd1", "a/b/c.psd1", "../x.psd1", "..\\x.psd1", "/abs.psd1", "./rel.psd1",
		"", "a..b", "x/y", "\\",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if unsafeZipEntryName(name) {
			return
		}
		if strings.Contains(name, "..") || strings.Contains(name, "\\") ||
			strings.HasPrefix(name, "/") || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") {
			t.Fatalf("unsafeZipEntryName(%q)=false but the name is a traversal/absolute path", name)
		}
	})
}

// FuzzParseModulesFromMOFBytes fuzzes the MOF text parser that extracts the
// module name/version/dependencies from a configuration document. The MOF bytes
// are read from the configuration repo, so they are not URL-untrusted but still
// must never panic. Property: every reported module carries a non-empty "name".
func FuzzParseModulesFromMOFBytes(f *testing.F) {
	for _, s := range [][]byte{
		[]byte("ModuleName = 'A'\nModuleVersion = '1.0'\n};"),
		[]byte("ModuleName = A; ModuleVersion = 1.0; RequiredModules = 'X','Y';"),
		[]byte("\xef\xbb\xbfModuleName = 'A'"),
		[]byte(nil),
		[]byte("garbage"),
		{0xff, 0xfe, 0x00, 0x41},
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, mofBytes []byte) {
		modules := parseModulesFromMOFBytes(mofBytes)
		for _, m := range modules {
			name, ok := m["name"].(string)
			if !ok || name == "" {
				t.Fatalf("parseModulesFromMOFBytes(%q) returned a module with no non-empty name: %#v", mofBytes, m)
			}
		}
	})
}

// FuzzDecodeMOFText fuzzes the low-level MOF decoding (BOM / UTF-16 detection).
// Property: arbitrary bytes must never panic and must produce a valid UTF-8
// string (Go strings are byte sequences; this just guards against an index
// out-of-range panic in the decode paths).
func FuzzDecodeMOFText(f *testing.F) {
	for _, s := range [][]byte{
		[]byte("hello"),
		[]byte("\xef\xbb\xbfhello"),
		[]byte{0xff, 0xfe, 0x00, 0x41},
		[]byte{0xfe, 0xff, 0x00, 0x41},
		{0x00},
		{0xff, 0xfe},
		{0xfe, 0xff},
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		_ = decodeMOFText(content)
	})
}
