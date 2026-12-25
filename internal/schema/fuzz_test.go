package schema

import (
	"encoding/json"
	"testing"
)

// FuzzClientBodyUnmarshal fuzzes the JSON decode target used by the GetDscAction
// handler (schema.ClientBody). The body is sent by the node, so it is entirely
// attacker-controlled. Property: arbitrary bytes (malformed JSON, huge fields,
// invalid UTF-8) must decode without panicking.
func FuzzClientBodyUnmarshal(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"ClientStatus":[{"Checksum":"abc","ChecksumAlgorithm":"SHA256","ConfigurationName":"web-01"}]}`),
		[]byte(`{}`),
		[]byte(`null`),
		[]byte(`{"ClientStatus":[]}`),
		[]byte(`not json at all`),
		[]byte(`{"ClientStatus":[{"Checksum":123,"ChecksumAlgorithm":true}]}`),
		{0xff, 0xfe, 0x00, 0x01},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var cBody ClientBody
		_ = json.Unmarshal(data, &cBody)
	})
}

// FuzzDscReportUnmarshal fuzzes the JSON decode target used by the SendReport
// handler (schema.DscReport). The body is sent by the node. Property: arbitrary
// bytes must decode without panicking, including via the FlexBool field.
func FuzzDscReportUnmarshal(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"JobId":"1","Status":"Success","RebootRequested":"True","Errors":[],"StatusData":[],"AdditionalData":[]}`),
		[]byte(`{}`),
		[]byte(`null`),
		[]byte(`{"RebootRequested":true}`),
		[]byte(`{"RebootRequested":false}`),
		[]byte(`{"RebootRequested":"1"}`),
		[]byte(`{"Errors":"not-an-array"}`),
		[]byte(`garbage`),
		{0xff, 0x00, 0x80},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var report DscReport
		_ = json.Unmarshal(data, &report)
	})
}

// FuzzFlexBoolUnmarshal fuzzes the tolerant-boolean decoder used for the
// RebootRequested field. It is reached on every SendReport, driven by untrusted
// input. Property: arbitrary bytes must decode without panicking and always to a
// valid bool (never a partial/undefined state).
func FuzzFlexBoolUnmarshal(f *testing.F) {
	for _, s := range []string{
		`"True"`, `"False"`, `"true"`, `"false"`, `"1"`, `"0"`, `"t"`, `"yes"`, `"y"`,
		`true`, `false`, `1`, `0`, `null`, `""`, `"garbage"`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var b FlexBool
		_ = json.Unmarshal(data, &b)
	})
}
