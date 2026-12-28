package api

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func TestManifestVersion(t *testing.T) {
	for _, tt := range []struct{ desc, text, want string }{
		{"line and block comments", "# ModuleVersion='0.1'\r\n@{ <# } ModuleVersion='9.0' #> 'moduleVERSION' = \"1.0\" # release\r\n}", "1.0"},
		{"multiline string", "@{ Description = @'\n}\nModuleVersion='7.0'\n'@\nModuleVersion='1.2' }", "1.2"},
		{"nested and quoted", "@{ Notes='don''t # }'; PrivateData=@{ModuleVersion='9.0'};ModuleVersion=1.2.3 }", "1.2.3"},
		{"expression", "@{ModuleVersion='1.0' + '2'}", ""},
		{"extra equals", "@{ModuleVersion=='1.0'}", ""},
		{"continued exports", "@{ FunctionsToExport = 'a',\n'b',\n'c'\nModuleVersion='1.0' }", "1.0"},
		{"blank", psd1(""), ""},
		{"single component", psd1("1"), ""},
		{"too long", psd1("1.2.3.4.5"), ""},
		{"trailing text", psd1("1.0-beta"), ""},
		{"duplicate", "@{ ModuleVersion='1.2';ModuleVersion='3.4' }", ""},
		{"multiline value", "@{ ModuleVersion =\n'1.2' }", "1.2"},
		{"similar key", "@{ MinimumModuleVersion='1.0' }", ""},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			_, got := extractModuleInfoFromPsd1("A.psd1", tt.text)
			if got != tt.want {
				t.Errorf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestManifestUTF16(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, bom := range []string{"", "\ufeff"} {
			units := utf16.Encode([]rune(bom + psd1("3.14")))
			data := make([]byte, len(units)*2)
			for i, u := range units {
				order.PutUint16(data[i*2:], u)
			}
			_, got := extractModuleInfoFromPsd1("A.psd1", string(data))
			if got != "3.14" {
				t.Errorf("%s BOM=%t got %q", order, bom != "", got)
			}
		}
	}
}
