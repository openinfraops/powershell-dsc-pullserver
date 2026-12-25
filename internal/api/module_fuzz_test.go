package api

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/moflib"
)

// FuzzExtractModuleInfo fuzzes the .psd1 module-version extractor used by the
// module upload handler. The content is the uploaded module's manifest, so it is
// attacker-controlled. Property: the module name is never empty (it falls back
// to "Unknown"), and parsing must never panic on huge/garbage input.
func FuzzExtractModuleInfo(f *testing.F) {
	for _, s := range []string{
		"@{\nModuleVersion = '1.2.3'\n}",
		"ModuleVersion = \"4.5.6\"",
		"ModuleVersion=7.8.9",
		"",
		"no version here",
		strings.Repeat("a", 2000),
		"\x00\xff",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, content string) {
		name, _ := extractModuleInfo(content)
		if name == "" {
			t.Fatalf("extractModuleInfo(%q) returned an empty module name", content)
		}
	})
}

// FuzzExtractModuleInfoFromPsd1 fuzzes the name/version extraction that takes
// the root .psd1 file name. Property: when a name is supplied, the extracted
// module name equals the .psd1 basename with the suffix removed.
func FuzzExtractModuleInfoFromPsd1(f *testing.F) {
	for _, s := range []string{
		"MyModule", "MyModule.psd1", "a/b/MyModule.psd1", "", "x.PSD1",
	} {
		f.Add(s, "@{\nModuleVersion='1.0'\n}")
	}
	f.Fuzz(func(t *testing.T, psd1Name, psd1Content string) {
		name, _ := extractModuleInfoFromPsd1(psd1Name, psd1Content)
		if psd1Name != "" {
			want := strings.TrimSuffix(filepath.Base(psd1Name), ".psd1")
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
		_ = moflib.DecodeText(content)
	})
}
