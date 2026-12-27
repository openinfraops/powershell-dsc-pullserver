package api

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"unicode/utf16"
)

// utf16LE encodes s in UTF-16 LE with a BOM, as Windows PowerShell can do.
func utf16LE(s string) string {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return string(out)
}

func newMOFUploadRequest(t *testing.T, filename string, content []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("mof_file", filename)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := fw.Write(content); err != nil {
		t.Fatalf("write form file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/configuration_models", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func TestReadConfigurationUpload_RejectsEmptyAndInvalidMOF(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		wantOK  bool
		code    int
	}{
		{"empty", "", false, http.StatusBadRequest},
		{"plain text", "hello world", false, http.StatusBadRequest},
		{"valid mof", "instance of OMI_ConfigurationDocument\n{\n Version=\"2.0.0\";\n};\n", true, http.StatusOK},
		{"valid mof in utf-16", utf16LE("instance of OMI_ConfigurationDocument\n{\n Version=\"2.0.0\";\n};\n"), true, http.StatusOK},
		{"plain text in utf-16", utf16LE("hello world"), false, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := newMOFUploadRequest(t, "test.mof", []byte(tc.content))
			_, _, ok := readConfigurationUpload(rec, req)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (body=%q)", ok, tc.wantOK, rec.Body.String())
			}
			if !tc.wantOK && rec.Code != tc.code {
				t.Fatalf("code = %d, want %d", rec.Code, tc.code)
			}
		})
	}
}
