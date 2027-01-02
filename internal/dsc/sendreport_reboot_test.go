package dsc

import (
	"testing"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/schema"
)

func TestExtractRebootRequester(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{
			name: "module and resource",
			in:   []string{`{"RebootRequested":"True","ModuleName":"xPSDesiredStateConfiguration","ResourceId":"[xPackage]MyPkg"}`},
			want: "xPSDesiredStateConfiguration:[xPackage]MyPkg",
		},
		{
			name: "source fallback when module missing",
			in:   []string{`{"RebootRequested":"true","SourceInfo":"C:\\x.ps1::1","ResourceId":"[xPackage]P"}`},
			want: "C:\\x.ps1::1:[xPackage]P",
		},
		{
			name: "no reboot requested",
			in:   []string{`{"RebootRequested":"False","ModuleName":"M","ResourceId":"R"}`},
			want: "",
		},
		{
			name: "unknown when no identifier",
			in:   []string{`{"RebootRequested":"True"}`},
			want: "(unknown)",
		},
		{
			name: "malformed json skipped",
			in:   []string{`{not-json`},
			want: "",
		},
		{
			name: "case insensitive key",
			in:   []string{`{"rebootrequested":"True","ModuleName":"M","ResourceId":"R"}`},
			want: "M:R",
		},
		{
			name: "second entry used",
			in:   []string{`{"RebootRequested":"False","ResourceId":"A"}`, `{"RebootRequested":"True","ResourceId":"B"}`},
			want: "B",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := extractRebootRequester(c.in); got != c.want {
				t.Fatalf("extractRebootRequester(%v) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestRebootRequestedString(t *testing.T) {
	if got := rebootRequestedString(schema.FlexBool(true)); got != "1" {
		t.Fatalf("true -> %q, want 1", got)
	}
	if got := rebootRequestedString(schema.FlexBool(false)); got != "0" {
		t.Fatalf("false -> %q, want 0", got)
	}
}
