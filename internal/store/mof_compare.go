package store

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strings"
	"unicode/utf16"
)

var (
	// @GenerationDate=12/26/2026 18:00:00, in the comment at the top of the file.
	mofHeaderDate = regexp.MustCompile(`(?m)^@GenerationDate=.*$`)
	// GenerationDate="12/26/2026 18:00:00"; in OMI_ConfigurationDocument.
	mofDocumentDate = regexp.MustCompile(`(?m)^[ \t]*GenerationDate[ \t]*=[ \t]*"[^"]*";[ \t]*\r?$`)
)

const mofDocumentInstance = "instance of OMI_ConfigurationDocument"

// sameCompiledMOF reports whether two MOFs only differ by the date of their
// compilation. PowerShell writes it in every MOF, so compiling an unchanged
// configuration again never gives the same bytes. Anything else is a difference,
// including a credential that was encrypted again.
func sameCompiledMOF(a, b []byte) bool {
	return bytes.Equal(a, b) || withoutCompilationDate(a) == withoutCompilationDate(b)
}

// withoutCompilationDate blanks the two places where PowerShell writes the date, and
// only those: a resource can have a property of the same name.
func withoutCompilationDate(mof []byte) string {
	text := decodeMOF(mof)
	if strings.HasPrefix(text, "/*") {
		if end := strings.Index(text, "*/"); end > 0 {
			text = mofHeaderDate.ReplaceAllString(text[:end], "") + text[end:]
		}
	}
	if i := strings.LastIndex(text, mofDocumentInstance); i >= 0 {
		text = text[:i] + mofDocumentDate.ReplaceAllString(text[i:], "")
	}
	return text
}

// decodeMOF returns the text of a MOF. Windows PowerShell writes UTF-16 with a byte
// order mark; PowerShell 7 can write UTF-8.
func decodeMOF(mof []byte) string {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(mof, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(mof, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	default:
		return string(bytes.TrimPrefix(mof, []byte{0xEF, 0xBB, 0xBF}))
	}
	if len(mof)%2 != 0 {
		return string(mof) // truncated: compared as it is
	}
	units := make([]uint16, 0, len(mof)/2)
	for i := 2; i < len(mof); i += 2 {
		units = append(units, order.Uint16(mof[i:]))
	}
	return string(utf16.Decode(units))
}
